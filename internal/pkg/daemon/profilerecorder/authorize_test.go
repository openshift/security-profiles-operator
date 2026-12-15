/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package profilerecorder

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	bpfrecorderapi "sigs.k8s.io/security-profiles-operator/api/grpc/bpfrecorder"
	enricherapi "sigs.k8s.io/security-profiles-operator/api/grpc/enricher"
	recordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	spodapi "sigs.k8s.io/security-profiles-operator/api/spod/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/daemon/profilerecorder/profilerecorderfakes"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
)

const (
	testPodName      = "pod"
	testPodNamespace = "ns"
)

func newAuthorizeSUT() (*RecorderReconciler, *profilerecorderfakes.FakeImpl) {
	mock := &profilerecorderfakes.FakeImpl{}

	return &RecorderReconciler{
		impl:   mock,
		log:    logr.Discard(),
		record: record.NewFakeRecorder(100),
	}, mock
}

func recordingFor(
	name string,
	kind recordingapi.ProfileRecordingKind,
	recorder recordingapi.ProfileRecorder,
	selector *metav1.LabelSelector,
	containers []string,
) recordingapi.ProfileRecording {
	return recordingapi.ProfileRecording{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testPodNamespace},
		Spec: recordingapi.ProfileRecordingSpec{
			Kind:        kind,
			Recorder:    recorder,
			PodSelector: selector,
			Containers:  containers,
		},
	}
}

func TestAuthorizedProfiles(t *testing.T) {
	t.Parallel()

	const value = "rec_ctr_abc_1"

	labelledNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   testPodNamespace,
			Labels: map[string]string{bindata.EnableRecordingLabel: "true"},
		},
	}
	matching := recordingFor("rec",
		recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
		&metav1.LabelSelector{MatchLabels: map[string]string{"app": "test"}}, nil)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              testPodName,
			Namespace:         testPodNamespace,
			Labels:            map[string]string{"app": "test"},
			CreationTimestamp: metav1.Now(),
		},
	}
	profile := profileToCollect{
		kind:      recordingapi.ProfileRecordingKindSeccompProfile,
		name:      value,
		container: "ctr",
	}

	for _, tc := range []struct {
		name       string
		prepare    func(*profilerecorderfakes.FakeImpl)
		profile    profileToCollect
		recorder   recordingapi.ProfileRecorder
		wantErr    bool
		authorized bool
	}{
		{
			name: "matching recording in a labelled namespace",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			name: "namespace without the recording label",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(&corev1.Namespace{
					ObjectMeta: metav1.ObjectMeta{Name: testPodNamespace},
				}, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "namespace not found",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(nil, kerrors.NewNotFound(schema.GroupResource{}, "ns"))
			},
		},
		{
			name: "namespace lookup fails",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(nil, errTest)
			},
			wantErr: true,
		},
		{
			name: "no recording",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{}, nil)
			},
		},
		{
			name: "listing the recordings fails",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(nil, errTest)
			},
			wantErr: true,
		},
		{
			name: "recording of another name",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("other",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{}, nil)},
				}, nil)
			},
		},
		{
			name: "recording of another kind",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindAppArmorProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{}, nil)},
				}, nil)
			},
		},
		{
			name: "recording with another recorder",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderLogs,
						&metav1.LabelSelector{}, nil)},
				}, nil)
			},
		},
		{
			name: "recording selecting other pods",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}, nil)},
				}, nil)
			},
		},
		{
			name: "recording without a pod selector",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						nil, nil)},
				}, nil)
			},
		},
		{
			name: "recording of other containers",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{}, []string{"other"})},
				}, nil)
			},
		},
		{
			name: "recording of the container",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{}, []string{"ctr"})},
				}, nil)
			},
			authorized: true,
		},
		{
			// The recording webhook keeps annotating the pods of a recording
			// which is being deleted.
			name: "recording being deleted",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)

				deleting := matching
				deleted := metav1.NewTime(time.Now().Add(-time.Hour))
				deleting.DeletionTimestamp = &deleted

				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{deleting},
				}, nil)
			},
			authorized: true,
		},
		{
			// A valid object name, but no valid label value for the profile.
			name: "recording name which is no DNS label",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{recordingFor("my.rec",
						recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
						&metav1.LabelSelector{}, nil)},
				}, nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSeccompProfile,
				name:      "my.rec_ctr_abc_1",
				container: "ctr",
			},
		},
		{
			name: "annotation value naming another container",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSeccompProfile,
				name:      "rec_victim_abc_1",
				container: "ctr",
			},
		},
		{
			name: "malformed annotation value",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSeccompProfile,
				name:      "rec-ctr",
				container: "ctr",
			},
		},
		{
			name: "deployed webhook configuration without a recording webhook",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(&admissionregv1.MutatingWebhookConfiguration{}, nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "deployed recording webhook selecting every namespace",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				hook := bindata.DefaultRecordingWebhook()
				hook.NamespaceSelector = &metav1.LabelSelector{}

				mock.GetMutatingWebhookConfigurationReturns(&admissionregv1.MutatingWebhookConfiguration{
					Webhooks: []admissionregv1.MutatingWebhook{*hook},
				}, nil)
				mock.GetNamespaceReturns(nil, errTest)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			name: "deployed recording webhook with a custom namespace selector",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				hook := bindata.DefaultRecordingWebhook()
				hook.NamespaceSelector = &metav1.LabelSelector{
					MatchLabels: map[string]string{"custom": "yes"},
				}

				mock.GetMutatingWebhookConfigurationReturns(&admissionregv1.MutatingWebhookConfiguration{
					Webhooks: []admissionregv1.MutatingWebhook{*hook},
				}, nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "deployed recording webhook excluding the pod",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				hook := bindata.DefaultRecordingWebhook()
				hook.ObjectSelector = &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "other"},
				}

				mock.GetMutatingWebhookConfigurationReturns(&admissionregv1.MutatingWebhookConfiguration{
					Webhooks: []admissionregv1.MutatingWebhook{*hook},
				}, nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "webhook configuration not readable",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil,
					kerrors.NewForbidden(schema.GroupResource{}, "", errTest))
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			name: "webhook configuration lookup fails",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil, errTest)
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sut, mock := newAuthorizeSUT()
			tc.prepare(mock)

			prf := profile
			if tc.profile.name != "" {
				prf = tc.profile
			}

			recorder := recordingapi.ProfileRecorderBpf
			if tc.recorder != "" {
				recorder = tc.recorder
			}

			got, err := sut.authorizedProfiles(t.Context(), pod, []profileToCollect{prf}, recorder)
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)

			if tc.authorized {
				require.Equal(t, []profileToCollect{prf}, got)
			} else {
				require.Empty(t, got)
			}
		})
	}
}

// A pod author must not be able to arm the BPF recorder or get a profile
// recorded by setting the recording annotations in a namespace where the
// recording webhook does not apply.
func TestReconcileIgnoresUnauthorizedAnnotations(t *testing.T) {
	t.Parallel()

	sut, mock := newAuthorizeSUT()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: testPodNamespace, Name: testPodName}}

	mock.GetPodReturns(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testPodName,
			Namespace: testPodNamespace,
			Annotations: map[string]string{
				config.SeccompProfileRecordBpfAnnotationKey + "ctr": "victim_ctr_abc_1",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}, nil)
	mock.GetNamespaceReturns(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testPodNamespace}}, nil)
	mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
		Items: []recordingapi.ProfileRecording{recordingFor("victim",
			recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
			&metav1.LabelSelector{}, nil)},
	}, nil)
	mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableBpfRecorder: ptrTrue()}},
	}, nil)

	_, err := sut.Reconcile(t.Context(), req)
	require.NoError(t, err)

	_, watched := sut.podsToWatch.Load(req.String())
	require.False(t, watched)
	require.Zero(t, mock.StartBpfRecorderCallCount())
	require.Zero(t, mock.DialBpfRecorderCallCount())
}

// A recording must not overwrite a profile which it did not record, even when
// the recorded profile has its name. Retrying cannot change the outcome, so the
// recorded data is dropped, while the other containers of the pod still get
// their profiles.
func TestCollectRefusesForeignProfiles(t *testing.T) {
	t.Parallel()

	const (
		foreign = "profile_foreign_4bbwm_1"
		own     = "profile_own_4bbwm_1"
	)

	for _, tc := range []struct {
		name     string
		recorder recordingapi.ProfileRecorder
		kind     recordingapi.ProfileRecordingKind
		key      string
		prepare  func(*profilerecorderfakes.FakeImpl)
	}{
		{
			name:     "seccomp bpf",
			recorder: recordingapi.ProfileRecorderBpf,
			kind:     recordingapi.ProfileRecordingKindSeccompProfile,
			key:      config.SeccompProfileRecordBpfAnnotationKey,
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
					Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableBpfRecorder: ptrTrue()}},
				}, nil)
				mock.SyscallsForProfileReturns(&bpfrecorderapi.SyscallsResponse{
					Syscalls: []string{"read"}, GoArch: runtime.GOARCH,
				}, nil)
			},
		},
		{
			name:     "apparmor bpf",
			recorder: recordingapi.ProfileRecorderBpf,
			kind:     recordingapi.ProfileRecordingKindAppArmorProfile,
			key:      config.ApparmorProfileRecordBpfAnnotationKey,
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
					Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableBpfRecorder: ptrTrue()}},
				}, nil)
				mock.ApparmorForProfileReturns(&bpfrecorderapi.ApparmorResponse{
					Files: &bpfrecorderapi.ApparmorResponse_Files{
						AllowedExecutables: []string{"/usr/bin/test"},
					},
				}, nil)
			},
		},
		{
			name:     "seccomp logs",
			recorder: recordingapi.ProfileRecorderLogs,
			kind:     recordingapi.ProfileRecordingKindSeccompProfile,
			key:      config.SeccompProfileRecordLogsAnnotationKey,
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
					Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableLogEnricher: ptrTrue()}},
				}, nil)
				mock.SyscallsReturns(&enricherapi.SyscallsResponse{
					Syscalls: []string{"read"}, GoArch: runtime.GOARCH,
				}, nil)
			},
		},
		{
			name:     "selinux logs",
			recorder: recordingapi.ProfileRecorderLogs,
			kind:     recordingapi.ProfileRecordingKindSelinuxProfile,
			key:      config.SelinuxProfileRecordLogsAnnotationKey,
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
					Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableLogEnricher: ptrTrue()}},
				}, nil)
				mock.AvcsReturns(&enricherapi.AvcResponse{
					Avc: []*enricherapi.AvcResponse_SelinuxAvc{{Tclass: "class", Tcontext: "0:1:2"}},
				}, nil)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sut, mock := newAuthorizeSUT()
			req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: testPodNamespace, Name: testPodName}}

			sut.podsToWatch.Store(req.String(), podToWatch{
				baseName: req.NamespacedName,
				recorder: tc.recorder,
				profiles: []profileToCollect{
					{kind: tc.kind, name: foreign, container: "foreign"},
					{kind: tc.kind, name: own, container: "own"},
				},
			})

			mock.GetPodReturns(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:        testPodName,
					Namespace:   testPodNamespace,
					Annotations: map[string]string{tc.key + "foreign": foreign, tc.key + "own": own},
				},
				Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
			}, nil)
			mock.GetRecordingReturns(&recordingapi.ProfileRecording{}, nil)
			tc.prepare(mock)

			var written []string

			mock.CreateOrUpdateCalls(func(
				_ context.Context, _ client.Client, obj client.Object, f controllerutil.MutateFn,
			) (controllerutil.OperationResult, error) {
				// Like controllerutil.CreateOrUpdate, which fetches the
				// existing object before it calls the mutate function.
				obj.SetResourceVersion("1")

				if obj.GetName() == "profile-foreign" {
					obj.SetLabels(map[string]string{"app": "foreign"})
				} else {
					obj.SetLabels(map[string]string{
						recordingapi.ProfileToRecordingLabel:          "profile",
						recordingapi.ProfileToRecordingNamespaceLabel: testPodNamespace,
					})
				}

				if err := f(); err != nil {
					return controllerutil.OperationResultNone, err
				}

				written = append(written, obj.GetName())

				return controllerutil.OperationResultUpdated, nil
			})

			_, err := sut.Reconcile(t.Context(), req)
			require.NoError(t, err)
			require.Equal(t, []string{"profile-own"}, written, "foreign profile got overwritten")

			_, watched := sut.podsToWatch.Load(req.String())
			require.False(t, watched, "pod is still watched")

			if tc.recorder == recordingapi.ProfileRecorderBpf {
				require.Equal(t, 1, mock.StopBpfRecorderCallCount())
			}
		})
	}
}

func TestCollectWritesOwnProfiles(t *testing.T) {
	t.Parallel()

	sut, mock := newAuthorizeSUT()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: testPodNamespace, Name: testPodName}}
	annotation := fmt.Sprintf("profile_replica-123_4bbwm_%d", time.Now().Unix())

	sut.podsToWatch.Store(req.String(), podToWatch{
		baseName: req.NamespacedName,
		recorder: recordingapi.ProfileRecorderBpf,
		profiles: []profileToCollect{{
			kind: recordingapi.ProfileRecordingKindSeccompProfile, name: annotation, container: "replica-123",
		}},
	})
	mock.GetPodReturns(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: testPodName, Namespace: testPodNamespace},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}, nil)
	mock.GetRecordingReturns(&recordingapi.ProfileRecording{}, nil)
	mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{
		Spec: spodapi.SPODSpec{Enricher: spodapi.SPODEnricherConfig{EnableBpfRecorder: ptrTrue()}},
	}, nil)
	mock.SyscallsForProfileReturns(&bpfrecorderapi.SyscallsResponse{
		Syscalls: []string{"read"}, GoArch: runtime.GOARCH,
	}, nil)

	var written []string

	mock.CreateOrUpdateCalls(func(
		_ context.Context, _ client.Client, obj client.Object, f controllerutil.MutateFn,
	) (controllerutil.OperationResult, error) {
		obj.SetResourceVersion("1")
		obj.SetLabels(map[string]string{
			recordingapi.ProfileToRecordingLabel:          "profile",
			recordingapi.ProfileToRecordingNamespaceLabel: testPodNamespace,
		})

		if err := f(); err != nil {
			return controllerutil.OperationResultNone, err
		}

		written = append(written, obj.GetName())

		return controllerutil.OperationResultUpdated, nil
	})

	_, err := sut.Reconcile(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"profile-replica-123"}, written)

	_, watched := sut.podsToWatch.Load(req.String())
	require.False(t, watched)
}

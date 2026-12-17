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
	"errors"
	"fmt"
	"runtime"
	"strings"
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

	// Without a readable webhook configuration, the recording webhook is the
	// one which the operator deploys for the SPOD.
	mock.GetSPODReturns(&spodapi.SecurityProfilesOperatorDaemon{}, nil)
	mock.GetMutatingWebhookConfigurationReturns(nil, kerrors.NewNotFound(
		admissionregv1.Resource("mutatingwebhookconfigurations"), bindata.MutatingWebhookConfigName,
	))

	return &RecorderReconciler{
		impl:   mock,
		log:    logr.Discard(),
		record: record.NewFakeRecorder(100),
	}, mock
}

// recordingWebhookConfig returns a webhook configuration with a recording
// webhook of the selectors.
func recordingWebhookConfig(
	namespaceSelector, objectSelector *metav1.LabelSelector,
) *admissionregv1.MutatingWebhookConfiguration {
	return &admissionregv1.MutatingWebhookConfiguration{
		Webhooks: []admissionregv1.MutatingWebhook{
			{Name: "binding.spo.io"},
			{
				Name:              bindata.RecordingWebhookName,
				NamespaceSelector: namespaceSelector,
				ObjectSelector:    objectSelector,
			},
		},
	}
}

// requireRecordingLabel returns the namespace selector of the recording
// webhook which the operator deploys by default.
func requireRecordingLabel() *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: bindata.EnableRecordingLabel, Operator: metav1.LabelSelectorOpExists,
	}}}
}

// spodWithRecordingWebhookOptions returns a SPOD which sets the selectors of
// the recording webhook.
func spodWithRecordingWebhookOptions(
	namespaceSelector, objectSelector *metav1.LabelSelector,
) *spodapi.SecurityProfilesOperatorDaemon {
	return &spodapi.SecurityProfilesOperatorDaemon{Spec: spodapi.SPODSpec{
		Webhook: spodapi.SPODWebhookConfig{Options: []spodapi.WebhookOptions{{
			Name:              bindata.RecordingWebhookName,
			NamespaceSelector: namespaceSelector,
			ObjectSelector:    objectSelector,
		}}},
	}}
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
	teamNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   testPodNamespace,
			Labels: map[string]string{"team": "a"},
		},
	}
	team := &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}
	forbidden := kerrors.NewForbidden(
		admissionregv1.Resource("mutatingwebhookconfigurations"), bindata.MutatingWebhookConfigName, errTest,
	)
	recordingsNamed := func(
		name string, kind recordingapi.ProfileRecordingKind, recorder recordingapi.ProfileRecorder,
	) *recordingapi.ProfileRecordingList {
		return &recordingapi.ProfileRecordingList{
			Items: []recordingapi.ProfileRecording{
				recordingFor(name, kind, recorder, &metav1.LabelSelector{}, nil),
			},
		}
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
			// Recording names are DNS subdomains, like web.frontend, which
			// name valid seccomp profiles and are valid label values.
			name: "seccomp recording name with a dot",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed("web.frontend",
					recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSeccompProfile,
				name:      "web.frontend_ctr_abc_1",
				container: "ctr",
			},
			authorized: true,
		},
		{
			name: "apparmor recording name with a dot",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed("web.frontend",
					recordingapi.ProfileRecordingKindAppArmorProfile, recordingapi.ProfileRecorderBpf), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindAppArmorProfile,
				name:      "web.frontend_ctr_abc_1",
				container: "ctr",
			},
			authorized: true,
		},
		{
			// Dots separate the namespaces of a CIL policy.
			name: "selinux recording name with a dot",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed("web.frontend",
					recordingapi.ProfileRecordingKindSelinuxProfile, recordingapi.ProfileRecorderLogs), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSelinuxProfile,
				name:      "web.frontend_ctr_abc_1",
				container: "ctr",
			},
			recorder: recordingapi.ProfileRecorderLogs,
		},
		{
			name: "selinux recording name",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed("web",
					recordingapi.ProfileRecordingKindSelinuxProfile, recordingapi.ProfileRecorderLogs), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSelinuxProfile,
				name:      "web_ctr_abc_1",
				container: "ctr",
			},
			recorder:   recordingapi.ProfileRecorderLogs,
			authorized: true,
		},
		{
			// CIL block names start with a letter.
			name: "selinux recording name starting with a digit",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed("1web",
					recordingapi.ProfileRecordingKindSelinuxProfile, recordingapi.ProfileRecorderLogs), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSelinuxProfile,
				name:      "1web_ctr_abc_1",
				container: "ctr",
			},
			recorder: recordingapi.ProfileRecorderLogs,
		},
		{
			// A valid object name, but no valid label value for the profile.
			name: "recording name longer than a label value",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(recordingsNamed(strings.Repeat("a", 64),
					recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf), nil)
			},
			profile: profileToCollect{
				kind:      recordingapi.ProfileRecordingKindSeccompProfile,
				name:      strings.Repeat("a", 64) + "_ctr_abc_1",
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
				mock.GetMutatingWebhookConfigurationReturns(
					recordingWebhookConfig(&metav1.LabelSelector{}, nil), nil,
				)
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
				mock.GetMutatingWebhookConfigurationReturns(recordingWebhookConfig(team, nil), nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "deployed recording webhook excluding the pod",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(recordingWebhookConfig(
					requireRecordingLabel(), &metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}},
				), nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "deployed recording webhook with a custom namespace selector selecting the namespace",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(recordingWebhookConfig(team, nil), nil)
				mock.GetNamespaceReturns(teamNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			name: "webhook configuration not readable",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil, forbidden)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			// Without the RBAC rule to read the deployed configuration, the
			// recording webhook of the SPOD applies, which does not select
			// the namespace although it has the recording label.
			name: "webhook configuration not readable and a custom namespace selector of the SPOD",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil, forbidden)
				mock.GetSPODReturns(spodWithRecordingWebhookOptions(team, nil), nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "webhook configuration not readable and a custom namespace selector of the SPOD selecting the namespace",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil, forbidden)
				mock.GetSPODReturns(spodWithRecordingWebhookOptions(team, nil), nil)
				mock.GetNamespaceReturns(teamNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			name: "webhook configuration not found and a custom object selector of the SPOD",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(spodWithRecordingWebhookOptions(
					nil, &metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}},
				), nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			// The operator does not deploy a static webhook configuration,
			// so the options of the SPOD do not apply to it.
			name: "webhook configuration not readable and a static configuration",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				spod := spodWithRecordingWebhookOptions(team, nil)
				spod.Spec.Webhook.StaticConfig = ptrTrue()

				mock.GetMutatingWebhookConfigurationReturns(nil, forbidden)
				mock.GetSPODReturns(spod, nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
			authorized: true,
		},
		{
			// The API server rejects such a webhook, so it applies to
			// nothing.
			name: "webhook configuration not found and an invalid namespace selector of the SPOD",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetSPODReturns(spodWithRecordingWebhookOptions(&metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{{
						Key: bindata.EnableRecordingLabel, Operator: "Invalid",
					}},
				}, nil), nil)
				mock.GetNamespaceReturns(labelledNamespace, nil)
				mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
					Items: []recordingapi.ProfileRecording{matching},
				}, nil)
			},
		},
		{
			name: "webhook configuration not readable and the SPOD lookup fails",
			prepare: func(mock *profilerecorderfakes.FakeImpl) {
				mock.GetMutatingWebhookConfigurationReturns(nil, forbidden)
				mock.GetSPODReturns(nil, errTest)
			},
			wantErr: true,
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

// The SPOD is only read if the deployed webhook configuration does not exist
// or may not be read. Other errors are returned, so that they get retried,
// instead of using selectors which may not be the deployed ones.
func TestRecordingEnabledWebhookReadErrors(t *testing.T) {
	t.Parallel()

	resource := admissionregv1.Resource("mutatingwebhookconfigurations")
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: testPodName, Namespace: testPodNamespace}}

	for name, tc := range map[string]struct {
		err      error
		fallback bool
	}{
		"not found": {
			err:      kerrors.NewNotFound(resource, bindata.MutatingWebhookConfigName),
			fallback: true,
		},
		"forbidden": {
			err: kerrors.NewForbidden(
				resource, bindata.MutatingWebhookConfigName, errors.New("no access"),
			),
			fallback: true,
		},
		"unavailable": {
			err: kerrors.NewServiceUnavailable("unavailable"),
		},
		"timeout": {
			err: context.DeadlineExceeded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sut, mock := newAuthorizeSUT()
			mock.GetMutatingWebhookConfigurationReturns(nil, tc.err)
			mock.GetNamespaceReturns(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name:   testPodNamespace,
				Labels: map[string]string{bindata.EnableRecordingLabel: ""},
			}}, nil)

			enabled, err := sut.recordingEnabled(t.Context(), pod)
			if tc.fallback {
				require.NoError(t, err)
				require.True(t, enabled)
				require.Equal(t, 1, mock.GetSPODCallCount())

				return
			}

			require.ErrorIs(t, err, tc.err)
			require.False(t, enabled)
			require.Zero(t, mock.GetSPODCallCount())
		})
	}
}

// The deployed recording webhook applies even if the SPOD configures another
// one, which is not read then.
func TestRecordingEnabledPrefersTheDeployedWebhook(t *testing.T) {
	t.Parallel()

	sut, mock := newAuthorizeSUT()
	mock.GetMutatingWebhookConfigurationReturns(recordingWebhookConfig(requireRecordingLabel(), nil), nil)
	mock.GetSPODReturns(spodWithRecordingWebhookOptions(
		&metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}, nil,
	), nil)
	mock.GetNamespaceReturns(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   testPodNamespace,
		Labels: map[string]string{bindata.EnableRecordingLabel: ""},
	}}, nil)

	enabled, err := sut.recordingEnabled(t.Context(), &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: testPodName, Namespace: testPodNamespace},
	})
	require.NoError(t, err)
	require.True(t, enabled)
	require.Zero(t, mock.GetSPODCallCount())

	_, _, configName := mock.GetMutatingWebhookConfigurationArgsForCall(0)
	require.Equal(t, bindata.MutatingWebhookConfigName, configName)
}

// Without the RBAC rule to read the deployed webhook configuration, a pod
// author must not be able to arm the BPF recorder in a namespace which the
// recording webhook of the SPOD does not select, even if the namespace has the
// recording label which the default recording webhook selects.
func TestReconcileIgnoresAnnotationsOutsideTheScopeOfTheSPOD(t *testing.T) {
	t.Parallel()

	sut, mock := newAuthorizeSUT()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: testPodNamespace, Name: testPodName}}

	mock.GetPodReturns(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testPodName,
			Namespace: testPodNamespace,
			Annotations: map[string]string{
				config.SeccompProfileRecordBpfAnnotationKey + "ctr": "rec_ctr_abc_1",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}, nil)
	mock.GetMutatingWebhookConfigurationReturns(nil, kerrors.NewForbidden(
		admissionregv1.Resource("mutatingwebhookconfigurations"), bindata.MutatingWebhookConfigName, errTest,
	))

	spod := spodWithRecordingWebhookOptions(&metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}, nil)
	spod.Spec.Enricher.EnableBpfRecorder = ptrTrue()
	mock.GetSPODReturns(spod, nil)
	mock.GetNamespaceReturns(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   testPodNamespace,
		Labels: map[string]string{bindata.EnableRecordingLabel: "true"},
	}}, nil)
	mock.ListRecordingsReturns(&recordingapi.ProfileRecordingList{
		Items: []recordingapi.ProfileRecording{recordingFor("rec",
			recordingapi.ProfileRecordingKindSeccompProfile, recordingapi.ProfileRecorderBpf,
			&metav1.LabelSelector{}, nil)},
	}, nil)

	_, err := sut.Reconcile(t.Context(), req)
	require.NoError(t, err)

	_, watched := sut.podsToWatch.Load(req.String())
	require.False(t, watched)
	require.Zero(t, mock.StartBpfRecorderCallCount())
	require.Zero(t, mock.DialBpfRecorderCallCount())
}

// Recording names with dots or a leading digit name valid seccomp and
// AppArmor profiles, but no valid SELinux profiles.
func TestValidateRecordingName(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		kind  recordingapi.ProfileRecordingKind
		name  string
		valid bool
	}{
		{recordingapi.ProfileRecordingKindSeccompProfile, "recording", true},
		{recordingapi.ProfileRecordingKindSeccompProfile, "my.recording", true},
		{recordingapi.ProfileRecordingKindAppArmorProfile, "my.recording", true},
		{recordingapi.ProfileRecordingKindSelinuxProfile, "recording", true},
		{recordingapi.ProfileRecordingKindSelinuxProfile, "my.recording", false},
		{recordingapi.ProfileRecordingKindSelinuxProfile, "1recording", false},
		{recordingapi.ProfileRecordingKindSeccompProfile, "1recording", true},
		{recordingapi.ProfileRecordingKindSeccompProfile, "Invalid.Name", false},
		{recordingapi.ProfileRecordingKindSeccompProfile, strings.Repeat("a", 63), true},
		{recordingapi.ProfileRecordingKindSeccompProfile, strings.Repeat("a", 64), false},
	} {
		err := validateRecordingName(tc.kind, tc.name)
		if tc.valid {
			require.NoError(t, err, "%s %s", tc.kind, tc.name)
		} else {
			require.ErrorIs(t, err, errNameNotValid, "%s %s", tc.kind, tc.name)
		}
	}
}

// The profiles of a recording with a dot in its name get the name as the value
// of the recording label, except for SELinux profiles, which such a recording
// cannot name.
func TestProfileLabelsOfRecordingNamesWithADot(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		kind  recordingapi.ProfileRecordingKind
		valid bool
	}{
		{recordingapi.ProfileRecordingKindSeccompProfile, true},
		{recordingapi.ProfileRecordingKindAppArmorProfile, true},
		{recordingapi.ProfileRecordingKindSelinuxProfile, false},
	} {
		sut, _ := newAuthorizeSUT()

		labels, err := profileLabels(t.Context(), sut, tc.kind, "web.frontend", "ctr", testPodNamespace)
		if !tc.valid {
			require.ErrorIs(t, err, errNameNotValid, tc.kind)

			continue
		}

		require.NoError(t, err, tc.kind)
		require.Equal(t, "web.frontend", labels[recordingapi.ProfileToRecordingLabel])
		require.Equal(t, "ctr", labels[recordingapi.ProfileToContainerLabel])
		require.Equal(t, testPodNamespace, labels[recordingapi.ProfileToRecordingNamespaceLabel])
	}
}

// The BPF recorder stores the profile of a recording with a dot in its name,
// like web.frontend, under the name of the recording and the container.
func TestCollectWritesProfilesOfRecordingNamesWithADot(t *testing.T) {
	t.Parallel()

	sut, mock := newAuthorizeSUT()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: testPodNamespace, Name: testPodName}}
	annotation := fmt.Sprintf("web.frontend_ctr_4bbwm_%d", time.Now().Unix())

	sut.podsToWatch.Store(req.String(), podToWatch{
		baseName: req.NamespacedName,
		recorder: recordingapi.ProfileRecorderBpf,
		profiles: []profileToCollect{{
			kind: recordingapi.ProfileRecordingKindSeccompProfile, name: annotation, container: "ctr",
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

	written := map[string]string{}

	mock.CreateOrUpdateCalls(func(
		_ context.Context, _ client.Client, obj client.Object, f controllerutil.MutateFn,
	) (controllerutil.OperationResult, error) {
		if err := f(); err != nil {
			return controllerutil.OperationResultNone, err
		}

		written[obj.GetName()] = obj.GetLabels()[recordingapi.ProfileToRecordingLabel]

		return controllerutil.OperationResultCreated, nil
	})

	_, err := sut.Reconcile(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"web.frontend-ctr": "web.frontend"}, written)

	_, watched := sut.podsToWatch.Load(req.String())
	require.False(t, watched)
}

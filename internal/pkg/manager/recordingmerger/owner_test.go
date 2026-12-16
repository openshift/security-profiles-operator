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

package recordingmerger

import (
	"context"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	apparmorprofileapi "sigs.k8s.io/security-profiles-operator/api/apparmorprofile/v1"
	profilebase "sigs.k8s.io/security-profiles-operator/api/profilebase/v1"
	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	seccompprofile "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
	selinuxprofileapi "sigs.k8s.io/security-profiles-operator/api/selinuxprofile/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

// A recording must not overwrite a merged profile it did not record, because
// the merged profile is cluster scoped and named after the recording and its
// container.
func TestCreateUpdateProfileRefusesForeignProfiles(t *testing.T) {
	t.Parallel()

	const (
		recordingName = "rec"
		namespace     = "ns"
		mergedName    = "rec-ctr"
	)

	recording := &profilerecordingapi.ProfileRecording{
		ObjectMeta: metav1.ObjectMeta{Name: recordingName, Namespace: namespace},
	}

	foreignLabels := map[string]map[string]string{
		"not recorded": {"app": "foo"},
		"recorded in another namespace": {
			profilerecordingapi.ProfileToRecordingLabel:          recordingName,
			profilerecordingapi.ProfileToRecordingNamespaceLabel: "other",
		},
	}

	for _, kind := range []struct {
		name      string
		kind      profilerecordingapi.ProfileRecordingKind
		mergeable mergeableProfile
		existing  func(labels map[string]string) client.Object
		empty     func() client.Object
		isChanged func(client.Object) bool
	}{
		{
			name:      "seccomp",
			kind:      profilerecordingapi.ProfileRecordingKindSeccompProfile,
			mergeable: &mergeableSeccompProfile{},
			existing: func(labels map[string]string) client.Object {
				return &seccompprofile.SeccompProfile{
					ObjectMeta: metav1.ObjectMeta{Name: mergedName, Labels: labels},
					Spec:       seccompprofile.SeccompProfileSpec{DefaultAction: seccompprofile.ActAllow},
				}
			},
			empty: func() client.Object { return &seccompprofile.SeccompProfile{} },
			isChanged: func(o client.Object) bool {
				sp, ok := o.(*seccompprofile.SeccompProfile)

				return !ok || sp.Spec.DefaultAction != seccompprofile.ActAllow
			},
		},
		{
			name:      "selinux",
			kind:      profilerecordingapi.ProfileRecordingKindSelinuxProfile,
			mergeable: &MergeableSelinuxProfile{},
			existing: func(labels map[string]string) client.Object {
				return &selinuxprofileapi.SelinuxProfile{
					ObjectMeta: metav1.ObjectMeta{Name: mergedName, Labels: labels},
					Spec: selinuxprofileapi.SelinuxProfileSpec{
						Inherit: []selinuxprofileapi.PolicyRef{{Name: "keep"}},
					},
				}
			},
			empty: func() client.Object { return &selinuxprofileapi.SelinuxProfile{} },
			isChanged: func(o client.Object) bool {
				sp, ok := o.(*selinuxprofileapi.SelinuxProfile)

				return !ok || len(sp.Spec.Inherit) != 1 || sp.Spec.Inherit[0].Name != "keep"
			},
		},
		{
			name:      "apparmor",
			kind:      profilerecordingapi.ProfileRecordingKindAppArmorProfile,
			mergeable: &mergeableAppArmorProfile{},
			existing: func(labels map[string]string) client.Object {
				return &apparmorprofileapi.AppArmorProfile{
					ObjectMeta: metav1.ObjectMeta{Name: mergedName, Labels: labels},
					Spec: apparmorprofileapi.AppArmorProfileSpec{
						Mode: apparmorprofileapi.AppArmorModeComplain,
					},
				}
			},
			empty: func() client.Object { return &apparmorprofileapi.AppArmorProfile{} },
			isChanged: func(o client.Object) bool {
				ap, ok := o.(*apparmorprofileapi.AppArmorProfile)

				return !ok || ap.Spec.Mode != apparmorprofileapi.AppArmorModeComplain
			},
		},
	} {
		for name, labels := range foreignLabels {
			t.Run(kind.name+" "+name, func(t *testing.T) {
				t.Parallel()

				cl := fake.NewClientBuilder().
					WithScheme(coverageTestScheme(t)).
					WithObjects(kind.existing(labels)).
					Build()

				_, err := createUpdateProfile(
					context.Background(), cl, recording, mergedName,
					kind.mergeable, kind.kind, "",
				)
				require.ErrorIs(t, err, util.ErrProfileOwnedByOtherRecording)

				got := kind.empty()
				require.NoError(t, cl.Get(context.Background(), client.ObjectKey{Name: mergedName}, got))
				require.False(t, kind.isChanged(got), "foreign profile got changed")
			})
		}
	}
}

// A conflict on the merged profile of one container must neither block the
// other containers nor lose the partial profiles of the conflicting one, which
// keep the recording until the conflict got resolved.
func TestMergeTypedProfilesSkipsForeignProfiles(t *testing.T) {
	t.Parallel()

	const (
		recordingName = "rec"
		namespace     = "ns"
	)

	partial := func(name, container string) *seccompprofile.SeccompProfile {
		return &seccompprofile.SeccompProfile{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
				profilerecordingapi.ProfileToRecordingLabel:          recordingName,
				profilerecordingapi.ProfileToRecordingNamespaceLabel: namespace,
				profilerecordingapi.ProfileToContainerLabel:          container,
				profilebase.ProfilePartialLabel:                      "true",
			}},
			Spec: seccompprofile.SeccompProfileSpec{
				DefaultAction: seccompprofile.ActErrno,
				Syscalls:      []seccompprofile.Syscall{allow("read")},
			},
		}
	}

	cl := fake.NewClientBuilder().
		WithScheme(coverageTestScheme(t)).
		WithObjects(partial("own-a", "own"), partial("own-b", "own"), partial("foreign-a", "foreign")).
		Build()
	reconciler := &PolicyMergeReconciler{
		client: cl, log: logr.Discard(), record: record.NewFakeRecorder(10),
	}
	recording := &profilerecordingapi.ProfileRecording{
		ObjectMeta: metav1.ObjectMeta{Name: recordingName, Namespace: namespace},
	}

	var written []string

	err := reconciler.mergeTypedProfiles(
		t.Context(), recording,
		func(
			_ context.Context, _ client.Client, _ *profilerecordingapi.ProfileRecording,
			name string, _ mergeableProfile, _ string,
		) (controllerutil.OperationResult, error) {
			if name == "rec-foreign" {
				return controllerutil.OperationResultNone, util.ErrProfileOwnedByOtherRecording
			}

			written = append(written, name)

			return controllerutil.OperationResultCreated, nil
		},
		&seccompprofile.SeccompProfile{},
		&seccompprofile.SeccompProfileList{},
	)
	require.ErrorIs(t, err, util.ErrProfileOwnedByOtherRecording)
	require.Equal(t, []string{"rec-own"}, written)

	left := &seccompprofile.SeccompProfileList{}
	require.NoError(t, cl.List(t.Context(), left))
	require.Len(t, left.Items, 1)
	require.Equal(t, "foreign-a", left.Items[0].Name)
}

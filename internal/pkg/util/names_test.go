/*
Copyright 2021 The Kubernetes Authors.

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

package util

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	seccompprofile "sigs.k8s.io/security-profiles-operator/api/seccompprofile/v1"
)

func TestNameHashing(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		prof      seccompprofile.SeccompProfile
		labelName string
	}{
		{
			name: "short name",
			prof: seccompprofile.SeccompProfile{
				TypeMeta: metav1.TypeMeta{
					Kind:       "SeccompProfile",
					APIVersion: "security-profiles-operator.x-k8s.io/v1",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "shortname-profile",
					Namespace: "security-profiles-operator",
				},
				Spec:   seccompprofile.SeccompProfileSpec{},
				Status: seccompprofile.SeccompProfileStatus{},
			},
			labelName: "SeccompProfile-shortname-profile",
		},
		{
			name: "long name",
			prof: seccompprofile.SeccompProfile{
				TypeMeta: metav1.TypeMeta{
					Kind:       "SeccompProfile",
					APIVersion: "security-profiles-operator.x-k8s.io/v1",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:      "this-is-a-very-long-name-surely-over-64-characters-omg-its-overflowing",
					Namespace: "security-profiles-operator",
				},
				Spec:   seccompprofile.SeccompProfileSpec{},
				Status: seccompprofile.SeccompProfileStatus{},
			},
			labelName: "SeccompProfile-9d42ecd8a72de861cc202ee69381e536088eec6dc43f8f8e",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			name := KindBasedDNSLengthName(&tc.prof)
			require.Equal(t, tc.labelName, name)
		})
	}
}

func TestCheckRecordingOwner(t *testing.T) {
	t.Parallel()

	profile := func(resourceVersion string, labels map[string]string) *seccompprofile.SeccompProfile {
		return &seccompprofile.SeccompProfile{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "recording-container",
				ResourceVersion: resourceVersion,
				Labels:          labels,
			},
		}
	}

	owned := map[string]string{
		profilerecordingapi.ProfileToRecordingLabel:          "recording",
		profilerecordingapi.ProfileToRecordingNamespaceLabel: "namespace",
	}

	for _, tc := range []struct {
		name    string
		profile *seccompprofile.SeccompProfile
		wantErr bool
	}{
		{
			name:    "profile does not exist yet",
			profile: profile("", nil),
		},
		{
			name:    "profile recorded by the same recording",
			profile: profile("1", owned),
		},
		{
			name:    "profile not recorded",
			profile: profile("1", map[string]string{"app": "foo"}),
			wantErr: true,
		},
		{
			name:    "profile without labels",
			profile: profile("1", nil),
			wantErr: true,
		},
		{
			name: "profile recorded in another namespace",
			profile: profile("1", map[string]string{
				profilerecordingapi.ProfileToRecordingLabel:          "recording",
				profilerecordingapi.ProfileToRecordingNamespaceLabel: "other",
			}),
			wantErr: true,
		},
		{
			name: "profile recorded by another recording",
			profile: profile("1", map[string]string{
				profilerecordingapi.ProfileToRecordingLabel:          "other",
				profilerecordingapi.ProfileToRecordingNamespaceLabel: "namespace",
			}),
			wantErr: true,
		},
		{
			name: "profile recorded before the namespace label existed",
			profile: profile("1", map[string]string{
				profilerecordingapi.ProfileToRecordingLabel: "recording",
			}),
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := CheckRecordingOwner(tc.profile, "recording", "namespace")
			if tc.wantErr {
				require.ErrorIs(t, err, ErrProfileOwnedByOtherRecording)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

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
	"slices"
	"strings"

	admissionregv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"

	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/manager/spod/bindata"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/util"
)

// The recorder reads the recording webhook configuration and the namespace of
// a pod to tell whether the recording webhook applies to it.
//
//nolint:lll // required for kubebuilder
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=mutatingwebhookconfigurations,verbs=get,resourceNames=spo-mutating-webhook-configuration
// +kubebuilder:rbac:groups=core,resources=namespaces,verbs=get

// authorizedProfiles drops the profiles whose annotation is not backed by a
// ProfileRecording that selects this pod, and all of them if the recording
// webhook does not apply to the pod or its namespace.
//
// The trace annotations are written by the recording webhook, but that webhook
// is gated by a namespace selector, so in a namespace where it never runs the
// pod author controls them outright. Profiles are cluster scoped and the
// recorded profile is named after the annotation, so an unfiltered annotation
// lets any user who can create a pod drive this privileged daemon into
// creating or overwriting an arbitrarily named profile that other namespaces
// may rely on.
func (r *RecorderReconciler) authorizedProfiles(
	ctx context.Context,
	pod *corev1.Pod,
	profiles []profileToCollect,
	recorder profilerecordingapi.ProfileRecorder,
) ([]profileToCollect, error) {
	if len(profiles) == 0 {
		return profiles, nil
	}

	enabled, err := r.recordingEnabled(ctx, pod)
	if err != nil {
		return nil, err
	}

	if !enabled {
		r.log.Info(
			"Ignoring recording annotations, the recording webhook does not apply to the pod",
			"pod", pod.Name, "namespace", pod.Namespace,
		)
		r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
			"ignoring recording annotations, profile recording is not enabled for namespace "+
				pod.Namespace+" or the pod")

		return nil, nil
	}

	recordings, err := r.ListRecordings(ctx, r.client, pod.Namespace)
	if err != nil {
		return nil, fmt.Errorf("list profile recordings: %w", err)
	}

	podLabels := k8slabels.Set(pod.GetLabels())
	authorized := make([]profileToCollect, 0, len(profiles))

	for _, profile := range profiles {
		// The annotation value starts with the recording and container name.
		// The trailing nonce and timestamp are not predictable, and are not
		// security relevant because the recorded profile is named from the
		// first two fields.
		parsed, err := parseProfileAnnotation(profile.name)
		if err != nil {
			// Drop it here. Passing it through would arm the node's BPF
			// recorder, which is exactly what authorization must prevent.
			r.log.Info(
				"Ignoring malformed recording annotation",
				"pod", pod.Name, "namespace", pod.Namespace,
				"annotation", profile.name, "error", err.Error(),
			)
			r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
				"ignoring malformed recording annotation: "+err.Error())

			continue
		}

		// The recording webhook writes the annotation of a container with the
		// name of that container in its value. A value naming another
		// container would record a container which the recording may not
		// cover, under a profile name the pod author chooses.
		if parsed.cntName != profile.container {
			r.log.Info(
				"Ignoring recording annotation of another container",
				"pod", pod.Name, "namespace", pod.Namespace,
				"container", profile.container, "annotation", profile.name,
			)
			r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
				"ignoring recording annotation of container "+profile.container+
					" which names container "+parsed.cntName)

			continue
		}

		// Recorded profiles are labelled with the recording name, so a name
		// which is no valid label value cannot be recorded. Rejecting it here
		// keeps the BPF recorder from being armed for a pod which it would
		// never be stopped for.
		if errs := validation.IsDNS1123Label(parsed.profileName); len(errs) > 0 {
			r.log.Info(
				"Ignoring recording annotation of a recording whose name is no DNS label",
				"pod", pod.Name, "namespace", pod.Namespace,
				"recording", parsed.profileName,
			)
			r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
				"ignoring recording annotation, the name of recording "+parsed.profileName+
					" is no DNS label: "+strings.Join(errs, ", "))

			continue
		}

		if recordingAuthorizes(r, recordings, podLabels, parsed, profile.kind, recorder) {
			authorized = append(authorized, profile)

			continue
		}

		r.log.Info(
			"Ignoring recording annotation with no matching profile recording",
			"pod", pod.Name, "namespace", pod.Namespace,
			"recording", parsed.profileName, "container", parsed.cntName,
		)
		r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
			"ignoring recording annotation with no matching profile recording: "+
				parsed.profileName)
	}

	return authorized, nil
}

// recordingAuthorizes reports whether one of the recordings asks for exactly
// this profile: same name, same kind, same recorder, a selector that matches
// the pod and a container the recording covers.
func recordingAuthorizes(
	r *RecorderReconciler,
	recordings *profilerecordingapi.ProfileRecordingList,
	podLabels k8slabels.Set,
	parsed *parsedAnnotation,
	kind profilerecordingapi.ProfileRecordingKind,
	recorder profilerecordingapi.ProfileRecorder,
) bool {
	if recordings == nil {
		return false
	}

	for i := range recordings.Items {
		recording := &recordings.Items[i]

		if recording.Name != parsed.profileName ||
			recording.Spec.Kind != kind ||
			recording.Spec.Recorder != recorder {
			continue
		}

		selector, err := metav1.LabelSelectorAsSelector(recording.Spec.PodSelector)
		if err != nil {
			r.log.Error(err, "Invalid pod selector on profile recording",
				"recording", recording.Name)

			continue
		}

		if !selector.Matches(podLabels) {
			continue
		}

		if recording.Spec.Containers != nil &&
			!slices.Contains(recording.Spec.Containers, parsed.cntName) {
			continue
		}

		return true
	}

	return false
}

// recordingEnabled reports whether the recording webhook applies to the pod:
// its object selector matches the pod and its namespace selector matches the
// namespace of the pod. Only then the recording annotations of the pod come
// from the webhook and not from the pod author.
func (r *RecorderReconciler) recordingEnabled(ctx context.Context, pod *corev1.Pod) (bool, error) {
	hook, err := r.recordingWebhook(ctx)
	if err != nil {
		return false, err
	}

	if hook == nil {
		return false, nil
	}

	objectSelector, err := webhookSelector(hook.ObjectSelector)
	if err != nil {
		return false, fmt.Errorf("object selector of the recording webhook: %w", err)
	}

	if !objectSelector.Matches(k8slabels.Set(pod.GetLabels())) {
		return false, nil
	}

	namespaceSelector, err := webhookSelector(hook.NamespaceSelector)
	if err != nil {
		return false, fmt.Errorf("namespace selector of the recording webhook: %w", err)
	}

	// Like for the webhook, no selector selects every namespace.
	if namespaceSelector.Empty() {
		return true, nil
	}

	namespace, err := r.GetNamespace(ctx, r.uncachedClient, pod.Namespace)
	if kerrors.IsNotFound(err) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("get namespace %s: %w", pod.Namespace, err)
	}

	if namespace == nil {
		return false, nil
	}

	return namespaceSelector.Matches(k8slabels.Set(namespace.GetLabels())), nil
}

// recordingWebhook returns the recording webhook which is deployed, or nil if
// the deployed configuration has none. If the configuration does not exist or
// the daemon may not read it, like when it is managed outside of the operator
// under another name, it is the one which the operator deploys. Other errors
// are returned, so that a transient failure gets retried.
func (r *RecorderReconciler) recordingWebhook(ctx context.Context) (*admissionregv1.MutatingWebhook, error) {
	cfg, err := r.GetMutatingWebhookConfiguration(
		ctx, r.uncachedClient, bindata.MutatingWebhookConfigName,
	)

	switch {
	case err == nil && cfg != nil:
		hook := bindata.RecordingWebhook(cfg)
		if hook == nil {
			r.log.Info(
				"No recording webhook configured, ignoring all recording annotations",
				"webhookConfiguration", bindata.MutatingWebhookConfigName,
			)
		}

		return hook, nil

	case err == nil, kerrors.IsNotFound(err), kerrors.IsForbidden(err):
		return bindata.DefaultRecordingWebhook(), nil

	default:
		return nil, fmt.Errorf(
			"get mutating webhook configuration %s: %w", bindata.MutatingWebhookConfigName, err,
		)
	}
}

// webhookSelector converts the selector of a webhook. Unlike for
// metav1.LabelSelectorAsSelector, a missing selector selects everything.
func webhookSelector(selector *metav1.LabelSelector) (k8slabels.Selector, error) {
	if selector == nil {
		return k8slabels.Everything(), nil
	}

	return metav1.LabelSelectorAsSelector(selector)
}

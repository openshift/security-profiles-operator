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

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	profilerecordingapi "sigs.k8s.io/security-profiles-operator/api/profilerecording/v1"
	"sigs.k8s.io/security-profiles-operator/internal/pkg/config"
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

		if recordingAuthorizes(r, recordings, podLabels, parsed, profile.kind, recorder) {
			// The recorded profiles are named after the recording and
			// labelled with its name, so a name which cannot name them
			// cannot be recorded. Rejecting it here keeps the BPF recorder
			// from being armed for a pod which it would never be stopped for.
			if err := validateRecordingName(profile.kind, parsed.profileName); err != nil {
				r.log.Info(
					"Ignoring recording annotation of a recording with an invalid name",
					"pod", pod.Name, "namespace", pod.Namespace,
					"recording", parsed.profileName, "error", err.Error(),
				)
				r.record.Event(pod, util.EventTypeWarning, reasonAnnotationParsing,
					"ignoring recording annotation: "+err.Error())

				continue
			}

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

// recordingSelectors are the selectors of the recording webhook.
type recordingSelectors struct {
	namespace k8slabels.Selector
	object    k8slabels.Selector
}

// recordingEnabled reports whether the recording webhook applies to the pod:
// its namespace selector has to select the namespace of the pod, by default
// the namespaces labelled with bindata.EnableRecordingLabel, and its object
// selector the pod. Only then the recording annotations of the pod come from
// the webhook and not from the pod author.
func (r *RecorderReconciler) recordingEnabled(ctx context.Context, pod *corev1.Pod) (bool, error) {
	selectors, err := r.recordingWebhookSelectors(ctx)
	if err != nil {
		return false, err
	}

	if !selectors.object.Matches(k8slabels.Set(pod.GetLabels())) {
		return false, nil
	}

	// Like for the webhook, no selector selects every namespace.
	if selectors.namespace.Empty() {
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

	return selectors.namespace.Matches(k8slabels.Set(namespace.GetLabels())), nil
}

// recordingWebhookSelectors returns the selectors of the recording webhook
// which is deployed. If its configuration does not exist or the daemon may not
// read it, they are the ones which the operator deploys for the SPOD. Other
// errors are returned, so that a transient failure gets retried instead of
// using selectors which may not be the deployed ones.
func (r *RecorderReconciler) recordingWebhookSelectors(ctx context.Context) (*recordingSelectors, error) {
	cfg, err := r.GetMutatingWebhookConfiguration(
		ctx, r.uncachedClient, bindata.MutatingWebhookConfigName,
	)
	if err == nil && cfg != nil {
		hook := bindata.RecordingWebhook(cfg)
		if hook == nil {
			// The pod authors set the recording annotations of all pods.
			r.log.Info(
				"No recording webhook configured, ignoring all recording annotations",
				"webhookConfiguration", bindata.MutatingWebhookConfigName,
			)

			return &recordingSelectors{namespace: k8slabels.Nothing(), object: k8slabels.Nothing()}, nil
		}

		return &recordingSelectors{
			namespace: r.webhookSelector(hook.NamespaceSelector, "namespace"),
			object:    r.webhookSelector(hook.ObjectSelector, "object"),
		}, nil
	}

	if err != nil && !kerrors.IsNotFound(err) && !kerrors.IsForbidden(err) {
		return nil, fmt.Errorf(
			"get mutating webhook configuration %s: %w", bindata.MutatingWebhookConfigName, err,
		)
	}

	logger := r.log
	if kerrors.IsNotFound(err) {
		logger = logger.V(config.VerboseLevel)
	}

	logger.Info(
		"Cannot read the recording webhook, using the one configured by the SPOD",
		"webhookConfiguration", bindata.MutatingWebhookConfigName, "error", fmt.Sprint(err),
	)

	spod, err := r.getSPOD(ctx)
	if err != nil {
		return nil, fmt.Errorf("get SPOD config: %w", err)
	}

	namespaceSelector, objectSelector := bindata.RecordingWebhookSelectors(
		spod.Spec.Webhook.Options, ptr.Deref(spod.Spec.Webhook.StaticConfig, false),
	)

	return &recordingSelectors{
		namespace: r.webhookSelector(namespaceSelector, "namespace"),
		object:    r.webhookSelector(objectSelector, "object"),
	}, nil
}

// webhookSelector converts a selector of the recording webhook. Unlike for
// metav1.LabelSelectorAsSelector, a missing selector selects everything.
func (r *RecorderReconciler) webhookSelector(selector *metav1.LabelSelector, kind string) k8slabels.Selector {
	if selector == nil {
		return k8slabels.Everything()
	}

	converted, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		// The API server rejects a webhook with it as well, so the webhook
		// applies to nothing.
		r.log.Error(err, "Invalid selector of the recording webhook", "selector", kind)

		return k8slabels.Nothing()
	}

	return converted
}

// validateRecordingName returns errNameNotValid if the profiles of the kind
// cannot be named after the recording. The recorded profiles are cluster
// scoped objects, whose names have to be DNS subdomains, and SELinux profile
// names cannot contain dots, which separate the namespaces of a CIL policy,
// and have to start with a letter like CIL block names. The recording name
// is the value of a label of the profiles as well.
func validateRecordingName(kind profilerecordingapi.ProfileRecordingKind, name string) error {
	validate := validation.IsDNS1123Subdomain
	if kind == profilerecordingapi.ProfileRecordingKindSelinuxProfile {
		validate = validateSelinuxRecordingName
	}

	if errs := append(validate(name), content.IsLabelValue(name)...); len(errs) > 0 {
		return fmt.Errorf("%w: %s", errNameNotValid, strings.Join(errs, ", "))
	}

	return nil
}

// validateSelinuxRecordingName validates the name of a SelinuxProfile
// recording like the SelinuxProfile names have to be.
func validateSelinuxRecordingName(name string) []string {
	errs := validation.IsDNS1123Label(name)
	if name != "" && (name[0] < 'a' || name[0] > 'z') {
		errs = append(errs, "must start with a lowercase letter")
	}

	return errs
}

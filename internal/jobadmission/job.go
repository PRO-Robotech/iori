// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
)

var (
	runMarker   = regexp.MustCompile(`^run-[0-9a-f]{64}$`)
	fenceMarker = regexp.MustCompile(`^fence-[0-9a-f]{64}$`)
)

type nativeJobSpec struct {
	Suspend           *bool  `json:"suspend"`
	ManualSelector    *bool  `json:"manualSelector"`
	Parallelism       *int64 `json:"parallelism"`
	Completions       *int64 `json:"completions"`
	BackoffLimit      *int64 `json:"backoffLimit"`
	CompletionMode    string `json:"completionMode"`
	ReplacementPolicy string `json:"podReplacementPolicy"`
	Selector          struct {
		MatchLabels map[string]string `json:"matchLabels"`
	} `json:"selector"`
	Template json.RawMessage `json:"template"`
}

type podTemplate struct {
	Metadata struct {
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec json.RawMessage `json:"spec"`
}

func (h *handler) validateCreate(ctx context.Context, req request, job object) (map[string]string, *status) {
	kind, command, template, ok := h.jobShape(job)
	if !ok || !emptyObject(job.Status) {
		return nil, forbidden("the Job must match a retained run or fence")
	}
	slot := jobledger.Slot{ClusterID: h.cfg.ClusterID, Namespace: h.cfg.Namespace, NamespaceUID: h.cfg.NamespaceUID, Name: job.Metadata.Name}
	if err := h.cfg.NamespaceVerifier.VerifyNamespace(ctx, slot); err != nil {
		return nil, checkEvidence(err, "the active arbitration namespace")
	}
	entry, err := h.cfg.Reservations.ReadSlot(ctx, slot)
	if err != nil {
		return nil, checkEvidence(err, "the exact arbitration reservation")
	}
	if entry == nil || entry.Ticket.Slot != slot || jobledger.JobName(entry.Ticket.Key) != slot.Name ||
		entry.Ticket.Key.InstallationID != h.cfg.InstallationID || entry.Ticket.Scope.InstallationID != h.cfg.InstallationID ||
		entry.Ticket.Key.Address != entry.Ticket.Scope.Address || entry.Ticket.Key.Address.AccountID != slot.Namespace {
		return nil, forbidden("no exact pending Job reservation")
	}
	if kind == kubeobserve.JobKindFence && entry.State == jobledger.Created && entry.Object.Kind == jobledger.PhysicalRun {
		return h.denyFenceAfterRetainedRun(ctx, req, job.Metadata, entry, command)
	}
	if entry.State != jobledger.Reserved || entry.Object != (jobledger.Physical{}) {
		return nil, forbidden("no exact pending Job reservation")
	}

	// Both CREATEs may be in flight while the entry remains Reserved. The
	// native name selects the winner and remains occupied through drain.
	if kind == kubeobserve.JobKindFence {
		return h.validateFenceCreate(req, job.Metadata, entry, command)
	}
	if command != entry.Ticket.RunMarker {
		return nil, forbidden("the Job run requires its exact permit and application identity")
	}
	if entry.Admission.Trusted() || entry.Admission.ActivationBundleDigest != "" {
		if !h.cfg.ProtectedLaunch || (!entry.HasTrustedAdmission() && !entry.HasBaseAdmission()) || !entry.Admission.Fresh(time.Now()) {
			return nil, forbidden("the Job run requires its active policy admission")
		}
		launch, ok := ReadProtectedTemplate(template, entry.Ticket.Key.Address.ApplicationID)
		if !ok || (entry.Admission.Trusted() && launch.Image.Digest != entry.Admission.ManifestDigest) ||
			launch.Generation != strconv.FormatInt(entry.Ticket.Pair.Generation, 10) ||
			launch.Revision != strconv.FormatInt(entry.Ticket.Pair.Revision, 10) {
			return nil, forbidden("the Job run requires its active policy admission")
		}
		if err := verifyPolicyTemplate(ctx, h.cfg.RunTemplates, *entry, template); err != nil {
			return nil, checkEvidence(err, "the current policy and approved run template")
		}
		reader, ok := h.cfg.Reservations.(ActivationReader)
		if !ok {
			return nil, forbidden("the Job run requires a confirmed open gate")
		}
		activation, err := reader.ReadOpenActivation(ctx, entry.Admission.Gate)
		if err != nil {
			return nil, checkEvidence(err, "the open Job gate")
		}
		if activation != entry.Admission.ActivationBundleDigest {
			return nil, forbidden("the Job reservation differs from its accepted activation bundle")
		}
		if !entry.Admission.Fresh(time.Now()) {
			return nil, forbidden("the Job run's trusted image approval expired")
		}
		return nil, nil
	}
	if !entry.HasBaseAdmission() || !h.matchesRunTemplate(template, entry.Ticket) {
		return nil, forbidden("the Job run requires its exact permit and application identity")
	}
	if err := h.cfg.RunTemplates.VerifyRunTemplate(ctx, entry.Ticket, template); err != nil {
		return nil, checkEvidence(err, "the approved run template")
	}
	return nil, nil
}

func (h *handler) validateFenceCreate(req request, job objectMetadata, entry *jobledger.Entry, marker string) (map[string]string, *status) {
	if !entry.FenceClaimed || marker != entry.Ticket.FenceMarker {
		return nil, forbidden("the Job fence requires its exact claimed permit")
	}
	// A historical claim can still have an in-flight CREATE.
	if entry.FenceDispatch == (jobledger.FenceDispatch{}) {
		return nil, nil
	}
	if !entry.HasAuditableFenceDispatch() {
		return nil, checkEvidence(jobledger.ErrUnavailable, "the exact Job fence dispatch")
	}
	if !h.auditableFenceWriter(req, job) {
		return nil, nil
	}

	audit, err := h.fenceCreateAudit(job, marker, "")
	if err != nil {
		return nil, checkEvidence(err, "the Job fence admission audit")
	}
	return map[string]string{kubeobserve.JobFenceCreateAuditAnnotation: audit}, nil
}

func (h *handler) denyFenceAfterRetainedRun(ctx context.Context, req request, job objectMetadata,
	entry *jobledger.Entry, marker string,
) (map[string]string, *status) {
	if !entry.HasAuditableFenceDispatch() || marker != entry.Ticket.FenceMarker || !h.auditableFenceWriter(req, job) ||
		!identityToken.MatchString(entry.Object.UID) || entry.Object.UID == job.UID {
		return nil, forbidden("no exact pending Job reservation")
	}
	reader, ok := h.cfg.NamespaceVerifier.(retainedJobReader)
	if !ok {
		return nil, checkEvidence(jobledger.ErrUnavailable, "the retained Job")
	}
	retained, err := reader.Read(ctx, entry.Ticket)
	if err != nil {
		return nil, checkEvidence(err, "the retained Job")
	}
	if retained != entry.Object {
		return nil, checkEvidence(jobledger.ErrDenied, "the retained Job")
	}
	audit, err := h.fenceCreateAudit(job, marker, retained.UID)
	if err != nil {
		return nil, checkEvidence(err, "the Job fence admission audit")
	}
	return map[string]string{kubeobserve.JobFenceCreateDenialAuditAnnotation: audit},
		forbidden(kubeobserve.JobFenceCreateRetainedRunDenialMessage)
}

func (h *handler) auditableFenceWriter(req request, job objectMetadata) bool {
	return req.Name == job.Name && h.cfg.Writer.UID != "" && req.User == h.cfg.Writer
}

func (h *handler) fenceCreateAudit(job objectMetadata, marker, retainedRunUID string) (string, error) {
	// The audit observer joins this attestation to the dispatch's Audit-ID
	// using the authenticated native event. AdmissionReview carries the
	// candidate UID in the final Job after the API server assigns it.
	audit, err := json.Marshal(struct {
		Namespace      string            `json:"namespace"`
		NamespaceUID   string            `json:"namespaceUID"`
		Name           string            `json:"name"`
		FenceMarker    string            `json:"fenceMarker"`
		CandidateUID   string            `json:"candidateUID"`
		SentinelImage  string            `json:"sentinelImage"`
		MatchLabels    map[string]string `json:"matchLabels"`
		RetainedRunUID string            `json:"retainedRunUID,omitempty"`
	}{
		Namespace: job.Namespace, NamespaceUID: h.cfg.NamespaceUID, Name: job.Name,
		FenceMarker: marker, CandidateUID: job.UID, SentinelImage: h.cfg.SentinelImage, MatchLabels: h.cfg.MatchLabels,
		RetainedRunUID: retainedRunUID,
	})
	return string(audit), err
}

func verifyPolicyTemplate(ctx context.Context, plans RunTemplateVerifier, entry jobledger.Entry, template json.RawMessage) error {
	if entry.Admission.ActivationBundleDigest != "" {
		if verifier, ok := plans.(ActivatedRunTemplateVerifier); ok {
			return verifier.VerifyActivatedRunTemplate(ctx, entry, template)
		}
	} else if verifier, ok := plans.(TrustedRunTemplateVerifier); ok {
		return verifier.VerifyTrustedRunTemplate(ctx, entry, template)
	}
	return jobledger.ErrDenied
}

func (h *handler) matchesRunTemplate(raw json.RawMessage, ticket jobledger.Ticket) bool {
	if h.cfg.ProtectedLaunch {
		_, ok := ReadProtectedTemplate(raw, ticket.Key.Address.ApplicationID)
		return ok
	}
	return matchesRunTemplate(raw, ticket)
}

func (h *handler) validStatusUpdate(old, updated json.RawMessage, job object) bool {
	if !sameNonStatusObject(old, updated) {
		return false
	}
	kind, _, _, ok := h.jobShape(job)
	return ok && (kind != kubeobserve.JobKindFence || unexecutedFence(job.Status))
}

func (h *handler) jobShape(job object) (kind, command string, template json.RawMessage, ok bool) {
	m := job.Metadata
	if !protectedName.MatchString(m.Name) || !identityToken.MatchString(m.UID) || m.GenerateName != "" ||
		m.deleting() || len(m.Owners) != 0 || !slices.Equal(m.Finalizers, []string{kubeobserve.JobRetentionFinalizer}) ||
		len(m.Annotations) != 3 || m.Annotations[kubeobserve.JobNamespaceUIDAnnotation] != h.cfg.NamespaceUID ||
		!maps.Equal(m.Labels, h.cfg.MatchLabels) {
		return "", "", nil, false
	}
	var native nativeJobSpec
	var pod podTemplate
	if !decodeStrictObject(job.Spec, &native) || json.Unmarshal(native.Template, &pod) != nil ||
		native.CompletionMode != "NonIndexed" || native.ReplacementPolicy != "Failed" ||
		native.ManualSelector == nil || *native.ManualSelector || !equals(native.Completions, 1) ||
		!equals(native.BackoffLimit, 0) || native.Suspend == nil ||
		len(native.Selector.MatchLabels) != 1 || native.Selector.MatchLabels["batch.kubernetes.io/controller-uid"] != m.UID ||
		!matchesNativeLabels(pod.Metadata.Labels, m) {
		return "", "", nil, false
	}
	kind = m.Annotations[kubeobserve.JobKindAnnotation]
	command = m.Annotations[kubeobserve.JobCommandAnnotation]
	switch kind {
	case kubeobserve.JobKindRun:
		ok = !*native.Suspend && equals(native.Parallelism, 1) && runMarker.MatchString(command)
	case kubeobserve.JobKindFence:
		ok = *native.Suspend && equals(native.Parallelism, 0) && fenceMarker.MatchString(command) &&
			matchesFenceTemplate(native.Template, h.cfg.SentinelImage)
	}
	return kind, command, native.Template, ok
}

func matchesNativeLabels(labels map[string]string, m objectMetadata) bool {
	return labels["batch.kubernetes.io/controller-uid"] == m.UID && labels["controller-uid"] == m.UID &&
		labels["batch.kubernetes.io/job-name"] == m.Name && labels["job-name"] == m.Name
}

func matchesRunTemplate(raw json.RawMessage, ticket jobledger.Ticket) bool {
	var pod struct {
		Spec struct {
			Restart             string `json:"restartPolicy"`
			ServiceAccountName  string `json:"serviceAccountName"`
			ServiceAccountAlias string `json:"serviceAccount"`
			AutomountToken      *bool  `json:"automountServiceAccountToken"`
			Containers          []struct {
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
	}
	account := ticket.Key.Address.ApplicationID
	if json.Unmarshal(raw, &pod) != nil || pod.Spec.Restart != "Never" || account == "" ||
		pod.Spec.ServiceAccountName != account || (pod.Spec.ServiceAccountAlias != "" && pod.Spec.ServiceAccountAlias != account) ||
		pod.Spec.AutomountToken == nil || *pod.Spec.AutomountToken {
		return false
	}
	for _, container := range pod.Spec.Containers {
		image, err := spec.ParseImage(container.Image)
		if err == nil && image.Digest == ticket.ImageDigest {
			return true
		}
	}
	return false
}

func matchesFenceTemplate(raw json.RawMessage, image string) bool {
	var pod struct {
		Metadata struct {
			Labels            map[string]string `json:"labels"`
			CreationTimestamp *string           `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Restart          string    `json:"restartPolicy"`
			AutomountToken   *bool     `json:"automountServiceAccountToken"`
			ServiceLinks     *bool     `json:"enableServiceLinks"`
			DNSPolicy        string    `json:"dnsPolicy"`
			Scheduler        string    `json:"schedulerName"`
			TerminationGrace *int64    `json:"terminationGracePeriodSeconds"`
			SecurityContext  *struct{} `json:"securityContext"`
			Containers       []struct {
				Name                     string    `json:"name"`
				Image                    string    `json:"image"`
				Command                  []string  `json:"command"`
				ImagePullPolicy          string    `json:"imagePullPolicy"`
				TerminationMessagePath   string    `json:"terminationMessagePath"`
				TerminationMessagePolicy string    `json:"terminationMessagePolicy"`
				Resources                *struct{} `json:"resources"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if !decodeStrictObject(raw, &pod) || pod.Metadata.CreationTimestamp != nil || len(pod.Metadata.Labels) != 4 ||
		pod.Spec.Restart != "Never" || pod.Spec.AutomountToken == nil || *pod.Spec.AutomountToken ||
		pod.Spec.ServiceLinks == nil || *pod.Spec.ServiceLinks || len(pod.Spec.Containers) != 1 ||
		!defaultString(pod.Spec.DNSPolicy, "ClusterFirst") || !defaultString(pod.Spec.Scheduler, "default-scheduler") ||
		(pod.Spec.TerminationGrace != nil && *pod.Spec.TerminationGrace != 30) {
		return false
	}
	container := pod.Spec.Containers[0]
	return container.Name == "fence" && container.Image == image && slices.Equal(container.Command, []string{"/bin/false"}) &&
		defaultString(container.ImagePullPolicy, "IfNotPresent") &&
		defaultString(container.TerminationMessagePath, "/dev/termination-log") &&
		defaultString(container.TerminationMessagePolicy, "File")
}

func unexecutedFence(raw json.RawMessage) bool {
	var report struct {
		Active                  int64     `json:"active"`
		Failed                  int64     `json:"failed"`
		Succeeded               int64     `json:"succeeded"`
		Ready                   int64     `json:"ready"`
		Terminating             int64     `json:"terminating"`
		CompletedIndexes        string    `json:"completedIndexes"`
		FailedIndexes           string    `json:"failedIndexes"`
		UncountedTerminatedPods *struct{} `json:"uncountedTerminatedPods"`
		Conditions              []struct {
			Type               string `json:"type"`
			Status             string `json:"status"`
			Reason             string `json:"reason"`
			Message            string `json:"message"`
			LastProbeTime      string `json:"lastProbeTime"`
			LastTransitionTime string `json:"lastTransitionTime"`
		} `json:"conditions"`
	}
	if !decodeStrictObject(raw, &report) || report.Active != 0 || report.Failed != 0 || report.Succeeded != 0 ||
		report.Ready != 0 || report.Terminating != 0 || report.CompletedIndexes != "" || report.FailedIndexes != "" ||
		len(report.Conditions) > 1 {
		return false
	}
	for _, condition := range report.Conditions {
		if condition.Type != "Suspended" || condition.Status != "True" {
			return false
		}
	}
	return true
}

func emptyObject(raw json.RawMessage) bool {
	return absent(raw) || decodeStrictObject(raw, &struct{}{})
}

func decodeStrictObject(raw json.RawMessage, dst any) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil
}

func equals(p *int64, n int64) bool {
	return p != nil && *p == n
}

func defaultString(actual, expected string) bool {
	return actual == "" || actual == expected
}

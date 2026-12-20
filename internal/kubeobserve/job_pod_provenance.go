// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var protectedJobPodOwnerName = regexp.MustCompile(`^iori-job-[0-9a-f]{52}$`)

// JobPodProvenanceQuery identifies a token-bound Pod, an installed
// ServiceAccount lifetime, and the Job name derived for the selected run.
// The Job UID is discovered in the CREATE-bound Pod; the external run owner
// independently authorizes that exact Job UID.
type JobPodProvenanceQuery struct {
	Name               string
	UID                UID
	ResourceVersion    ResourceVersion
	ServiceAccountName string
	ServiceAccountUID  UID
	JobName            string
	WebhookName        string
	Creator            string
	CreatorUID         string
}

// TerminalJobPodProvenanceQuery pins the enrolled Job UID and the exact
// terminal Pod version selected by the inventory reader.
type TerminalJobPodProvenanceQuery struct {
	JobPodProvenanceQuery
	JobUID UID
}

// RegisteredTerminalJobPodQuery joins a trusted CREATE registration with the
// terminal Pod version selected by the caller.
type RegisteredTerminalJobPodQuery struct {
	JobName            string
	JobUID             UID
	PodName            string
	PodUID             UID
	ResourceVersion    ResourceVersion
	ServiceAccountName string
	FinalCreateDigest  string
	Phase              PodPhase
}

// VerifyRegisteredJobLaunch binds a WAL-confirmed validating CREATE shape to
// the live Pod, its Namespace and ServiceAccount and the exact admitted Job.
// Registration can precede persistence. A live read is required before use.
func (r *PodProvenanceReader) VerifyRegisteredJobLaunch(ctx context.Context, query PodProvenanceQuery,
	verify func(json.RawMessage) error,
) (PodProvenance, error) {
	return r.verifyRegisteredJobLaunch(ctx, query, verify, false)
}

// VerifyRegisteredTerminalJobLaunch verifies the final CREATE seal from the
// Job's WAL registration against one retained terminal Pod resource version.
func (r *PodProvenanceReader) VerifyRegisteredTerminalJobLaunch(ctx context.Context, query PodProvenanceQuery,
	verify func(json.RawMessage) error,
) (PodProvenance, error) {
	if !validVersion(query.ResourceVersion) {
		return PodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.verifyRegisteredJobLaunch(ctx, query, verify, true)
}

func (r *PodProvenanceReader) verifyRegisteredJobLaunch(ctx context.Context, query PodProvenanceQuery,
	verify func(json.RawMessage) error, terminal bool,
) (PodProvenance, error) {
	if r == nil || r.http == nil {
		return PodProvenance{}, ErrInvalidConfig
	}
	owner := query.Owner
	if r.deployment != nil || !query.valid() || !protectedJobPodOwnerName.MatchString(owner.Name) || owner.Kind != "Job" ||
		!jwsv1.ValidJTI(string(owner.UID)) || !jwsv1.ValidJTI(string(query.UID)) || !jwsv1.ValidJTI(string(query.ServiceAccountUID)) ||
		owner.UID == query.UID || query.FinalCreateDigest == "" || verify == nil {
		return PodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.readProvenance(ctx, query, verify, &podReadCheck{terminalJob: terminal, controller: func(pod Pod) (OwnerReference, bool) {
		phaseMatches := pod.Phase == PodPending || pod.Phase == PodRunning
		if terminal {
			phaseMatches = pod.Phase == PodSucceeded || pod.Phase == PodFailed
		}
		if !phaseMatches {
			return OwnerReference{}, false
		}
		ref, ok := jobPodController(pod, owner.Name)
		return ref, ok && ref == owner
	}})
}

// VerifyRegisteredTerminalJobPod matches a registered final CREATE seal to a
// terminal Pod at the exact observed Kubernetes object version. The credential
// needs GET on the pinned Namespace and the Pod.
func (r *PodProvenanceReader) VerifyRegisteredTerminalJobPod(ctx context.Context, query RegisteredTerminalJobPodQuery) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if r.deployment != nil || !protectedJobPodOwnerName.MatchString(query.JobName) ||
		!jwsv1.ValidJTI(string(query.JobUID)) || !jwsv1.ValidJTI(string(query.PodUID)) || query.JobUID == query.PodUID ||
		!dnsSubdomain(query.PodName) || !validVersion(query.ResourceVersion) || !dnsSubdomain(query.ServiceAccountName) ||
		!podShapeDigest.MatchString(query.FinalCreateDigest) || (query.Phase != PodSucceeded && query.Phase != PodFailed) {
		return ErrInvalidPodProvenanceQuery
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return err
	}
	pod := PodProvenanceQuery{
		Name: query.PodName, UID: query.PodUID, ResourceVersion: query.ResourceVersion,
		ServiceAccountName: query.ServiceAccountName, FinalCreateDigest: query.FinalCreateDigest,
	}
	check := podReadCheck{terminalJob: true, controller: func(pod Pod) (OwnerReference, bool) {
		owner, ok := jobPodController(pod, query.JobName)
		return owner, ok && owner.UID == query.JobUID && pod.Phase == query.Phase
	}}
	if _, err := r.readPod(ctx, credential, pod, nil, &check); err != nil {
		return err
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	return nil
}

// VerifyAdmittedJobLaunch checks a Metadata CREATE event from the caller's
// authenticated audit source and verifies the approved launch on the same
// persisted Pod used to resolve the direct Job controller. The verifier must
// not retain the Pod body. A pending Pod can prove its launch during init.
func (r *PodProvenanceReader) VerifyAdmittedJobLaunch(ctx context.Context, query JobPodProvenanceQuery, trustedEvent []byte,
	verify func(json.RawMessage) error,
) (AdmittedPodProvenance, error) {
	return r.verifyAdmittedJobPod(ctx, query, trustedEvent, verify, podReadCheck{controller: func(pod Pod) (OwnerReference, bool) {
		if pod.Phase != PodPending && pod.Phase != PodRunning {
			return OwnerReference{}, false
		}
		return jobPodController(pod, query.JobName)
	}})
}

// VerifyAdmittedTerminalJobLaunch requires the exact enrolled Job as the
// direct controller of a Succeeded or Failed Pod. An independently verified
// Metadata CREATE event must bind the persisted Pod's UID to the final seal,
// including the tracking finalizer removed during Job accounting. The verifier
// must not retain the raw Pod.
func (r *PodProvenanceReader) VerifyAdmittedTerminalJobLaunch(ctx context.Context, query TerminalJobPodProvenanceQuery, trustedEvent []byte,
	verify func(json.RawMessage) error,
) (AdmittedPodProvenance, error) {
	if !validVersion(query.ResourceVersion) || !jwsv1.ValidJTI(string(query.JobUID)) ||
		query.JobUID == query.UID || query.CreatorUID == "" {
		return AdmittedPodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.verifyAdmittedJobPod(ctx, query.JobPodProvenanceQuery, trustedEvent, verify, podReadCheck{
		terminalJob: true,
		controller: func(pod Pod) (OwnerReference, bool) {
			if pod.Phase != PodSucceeded && pod.Phase != PodFailed {
				return OwnerReference{}, false
			}
			owner, ok := jobPodController(pod, query.JobName)
			return owner, ok && owner.UID == query.JobUID
		},
	})
}

func (r *PodProvenanceReader) verifyAdmittedJobPod(ctx context.Context, query JobPodProvenanceQuery, trustedEvent []byte,
	verify func(json.RawMessage) error, check podReadCheck,
) (AdmittedPodProvenance, error) {
	if r == nil || r.http == nil {
		return AdmittedPodProvenance{}, ErrInvalidConfig
	}
	pod := PodProvenanceQuery{Name: query.Name, UID: query.UID, ResourceVersion: query.ResourceVersion,
		ServiceAccountName: query.ServiceAccountName, ServiceAccountUID: query.ServiceAccountUID}
	if verify == nil || r.deployment != nil || !pod.validIdentity() || !jwsv1.ValidJTI(string(query.UID)) ||
		!protectedJobPodOwnerName.MatchString(query.JobName) || !dnsSubdomain(query.WebhookName) ||
		!visibleASCII(query.Creator, 253) || query.Creator == "system:anonymous" ||
		(query.CreatorUID != "" && !jwsv1.ValidID(query.CreatorUID)) {
		return AdmittedPodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	audit, err := readPodCreateAudit(trustedEvent, r.namespace, podCreateAuditSubject{
		name: query.Name, uid: query.UID, webhook: query.WebhookName,
		creator: query.Creator, creatorUID: query.CreatorUID, requireScopedDigest: true,
	})
	if err != nil {
		return AdmittedPodProvenance{}, err
	}
	pod.FinalCreateDigest = audit.digest
	provenance, err := r.readProvenance(ctx, pod, verify, &check)
	if err != nil {
		return AdmittedPodProvenance{}, err
	}
	return AdmittedPodProvenance{PodProvenance: provenance, AuditID: audit.id, CompletedAt: audit.completedAt}, nil
}

func jobPodController(pod Pod, expectedName string) (OwnerReference, bool) {
	// The Pod decoder has already rejected duplicate UIDs and multiple controllers.
	index := slices.IndexFunc(pod.OwnerReferences, func(ref OwnerReference) bool { return ref.Controller })
	if index < 0 {
		return OwnerReference{}, false
	}
	owner := pod.OwnerReferences[index]
	return owner, owner.APIVersion == "batch/v1" && owner.Kind == "Job" && owner.Name == expectedName &&
		owner.UID != pod.UID && jwsv1.ValidJTI(string(owner.UID))
}

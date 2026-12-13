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

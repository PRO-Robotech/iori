// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// JobPodRegistration identifies the exact candidate inspected by the
// validating webhook before a live CREATE. Kubernetes can still reject or
// fail to store it. It carries no Pod body or workload input values.
type JobPodRegistration struct {
	Namespace, ServiceAccount, JobName, JobUID          string
	PodName, PodUID, AdmissionUID, ShapeDigest          string
	ProfileID, ProfileDigest, LaunchPlanDigest          string
	AssignmentGeneration, Revision, Creator, CreatorUID string
}

// JobPodRegistrar confirms a durable registration for the already checked
// candidate. Its installed owner independently binds the exact Job and
// namespace lifetime to an active admission profile before acknowledging.
type JobPodRegistrar interface {
	RegisterJobPod(context.Context, JobPodRegistration) error
}

func (h *handler) registerJobPod(ctx context.Context, req request, p pod, shape string) *status {
	if h.jobPods == nil {
		return nil
	}
	approval := h.directApprovals[p.profileKey()][p.planKey()]
	if approval.Job == nil {
		return nil
	}
	owner, ok := p.controllingOwner()
	if !ok || !jwsv1.ValidJTI(req.UID) || !jwsv1.ValidJTI(p.Metadata.UID) ||
		!workloaddelivery.ValidConfigMapName(p.Metadata.Name) || (req.Name != "" && req.Name != p.Metadata.Name) ||
		req.User.Username != approval.Job.Creator || req.User.UID != approval.Job.CreatorUID {
		return denied("Job Pod registration requires the exact final object and creator")
	}
	if err := h.jobPods.RegisterJobPod(ctx, JobPodRegistration{
		Namespace: approval.Namespace, ServiceAccount: approval.ServiceAccount, JobName: owner.Name, JobUID: owner.UID,
		PodName: p.Metadata.Name, PodUID: p.Metadata.UID, AdmissionUID: req.UID, ShapeDigest: shape,
		ProfileID: approval.ProfileID, ProfileDigest: approval.ProfileDigest, LaunchPlanDigest: approval.LaunchPlanDigest,
		AssignmentGeneration: approval.AssignmentGeneration, Revision: approval.Revision,
		Creator: approval.Job.Creator, CreatorUID: approval.Job.CreatorUID,
	}); err != nil || ctx.Err() != nil {
		return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "could not confirm Job Pod registration"}
	}
	return nil
}

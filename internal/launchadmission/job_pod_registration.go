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
	Namespace            string `json:"namespace"`
	ServiceAccount       string `json:"serviceAccount"`
	JobName              string `json:"jobName"`
	JobUID               string `json:"jobUid"`
	PodName              string `json:"podName"`
	PodUID               string `json:"podUid"`
	AdmissionUID         string `json:"admissionUid"`
	ShapeDigest          string `json:"shapeDigest"`
	ProfileID            string `json:"profileId"`
	ProfileDigest        string `json:"profileDigest"`
	LaunchPlanDigest     string `json:"launchPlanDigest"`
	AssignmentGeneration string `json:"assignmentGeneration"`
	Revision             string `json:"revision"`
	Creator              string `json:"creator"`
	CreatorUID           string `json:"creatorUid"`
}

// Valid checks the complete candidate shape at both ends of the private
// transport. Confirmation still requires an independent native Job and ledger.
func (r JobPodRegistration) Valid() bool {
	job := DirectJobApproval{Name: r.JobName, Creator: r.Creator, CreatorUID: r.CreatorUID}
	return namespaceName.MatchString(r.Namespace) && jwsv1.ValidApplicationID(r.ServiceAccount) &&
		job.valid() && r.CreatorUID != "" && jwsv1.ValidJTI(r.JobUID) &&
		workloaddelivery.ValidConfigMapName(r.PodName) && jwsv1.ValidJTI(r.PodUID) && r.PodUID != r.JobUID &&
		jwsv1.ValidJTI(r.AdmissionUID) && workloaddelivery.ValidMaterialDigest(r.ShapeDigest) &&
		jwsv1.ValidID(r.ProfileID) && workloaddelivery.ValidMaterialDigest(r.ProfileDigest) &&
		workloaddelivery.ValidMaterialDigest(r.LaunchPlanDigest) &&
		positiveDecimal(r.AssignmentGeneration) && positiveDecimal(r.Revision)
}

// JobPodRegistrar confirms a durable registration for the already checked
// candidate. Its installed owner independently binds the exact Job and
// namespace lifetime to an active admission profile before acknowledging.
type JobPodRegistrar interface {
	RegisterJobPod(context.Context, JobPodRegistration) error
}

func (h *handler) registerJobPod(ctx context.Context, req request, p pod, shape string, approved *DirectApproval) *status {
	if h.jobPods == nil {
		return nil
	}
	approval := h.directApprovals[p.profileKey()][p.planKey()]
	if approved != nil {
		approval = *approved
	}
	if approval.Job == nil {
		return nil
	}
	owner, ok := p.controllingOwner()
	if !ok || (req.Name != "" && req.Name != p.Metadata.Name) ||
		req.User.Username != approval.Job.Creator || req.User.UID != approval.Job.CreatorUID {
		return denied("Job Pod registration requires the exact final object and creator")
	}
	candidate := JobPodRegistration{
		Namespace: approval.Namespace, ServiceAccount: approval.ServiceAccount, JobName: owner.Name, JobUID: owner.UID,
		PodName: p.Metadata.Name, PodUID: p.Metadata.UID, AdmissionUID: req.UID, ShapeDigest: shape,
		ProfileID: approval.ProfileID, ProfileDigest: approval.ProfileDigest, LaunchPlanDigest: approval.LaunchPlanDigest,
		AssignmentGeneration: approval.AssignmentGeneration, Revision: approval.Revision,
		Creator: approval.Job.Creator, CreatorUID: approval.Job.CreatorUID,
	}
	if !candidate.Valid() {
		return denied("Job Pod registration requires the exact final object and creator")
	}
	if err := h.jobPods.RegisterJobPod(ctx, candidate); err != nil || ctx.Err() != nil {
		return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "could not confirm Job Pod registration"}
	}
	return nil
}

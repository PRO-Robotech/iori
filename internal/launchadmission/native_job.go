// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	NativeJobMutatePath   = "/mutate/native-job-pod"
	NativeJobValidatePath = "/validate/native-job-pod"
	NativeJobCreator      = "system:serviceaccount:kube-system:job-controller"
)

// NativeJobPodQuery carries only locators from the inspected Pod. The resolver
// must confirm the current sealed plan and physical Job UID independently.
type NativeJobPodQuery struct {
	Namespace, ServiceAccount, JobName, JobUID    string
	ProfileID, ProfileDigest, LaunchPlanDigest    string
	EnvironmentID, AssignmentGeneration, Revision string
}

type ResolveNativeJobApproval func(context.Context, NativeJobPodQuery) (*DirectApproval, error)

type nativeJobPods struct {
	creatorUID string
	resolver   ResolveNativeJobApproval
}

// NewNativeJobPodAdmission serves the existing launcher mutation and
// validation for dynamically resolved Job Pods. It requires the exact built-in
// Job controller identity and a durable final-form registration on CREATE.
func NewNativeJobPodAdmission(carrierImage, creatorUID string, resolve ResolveNativeJobApproval, register JobPodRegistrar) (http.Handler, error) {
	if !pinnedImage(carrierImage) || !jwsv1.ValidJTI(creatorUID) || resolve == nil || register == nil {
		return nil, errors.New("native Job Pod admission requires pinned launcher, creator and protected owner")
	}
	return &handler{carrierImage: carrierImage, accountScopes: true, jobPods: register,
		nativeJobs: &nativeJobPods{creatorUID: creatorUID, resolver: resolve}}, nil
}

func (p pod) jobApprovalQuery() (NativeJobPodQuery, bool) {
	profile, plan := p.profileKey(), p.planKey()
	owner, found := p.controllingOwner()
	_, ordinaryDatabaseAccess := p.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel]
	if ordinaryDatabaseAccess || p.Spec.RestartPolicy != "Never" || !found || owner.APIVersion != "batch/v1" || owner.Kind != "Job" ||
		p.Metadata.Labels["batch.kubernetes.io/controller-uid"] != owner.UID || p.Metadata.Labels["controller-uid"] != owner.UID {
		return NativeJobPodQuery{}, false
	}
	query := NativeJobPodQuery{Namespace: profile.workload.namespace, ServiceAccount: profile.workload.serviceAccount,
		JobName: owner.Name, JobUID: owner.UID, ProfileID: profile.profileID, ProfileDigest: plan.profileDigest,
		LaunchPlanDigest: plan.launchPlanDigest, EnvironmentID: p.Metadata.Labels[deploymentEnvironmentLabel],
		AssignmentGeneration: plan.assignmentGeneration, Revision: plan.revision}
	job := DirectJobApproval{Name: query.JobName, Creator: NativeJobCreator}
	return query, ids.IsValid(query.Namespace, "acc") && jwsv1.ValidApplicationID(query.ServiceAccount) &&
		jwsv1.ValidEnvironmentID(query.EnvironmentID) && job.valid() && jwsv1.ValidJTI(query.JobUID) && jwsv1.ValidID(query.ProfileID) &&
		workloaddelivery.ValidMaterialDigest(query.ProfileDigest) && workloaddelivery.ValidMaterialDigest(query.LaunchPlanDigest) &&
		positiveDecimal(query.AssignmentGeneration) && positiveDecimal(query.Revision)
}

func (h *handler) checkNativeJobPod(ctx context.Context, req request, p, old pod, mutate bool) ([]patchOperation, *DirectApproval, error) {
	query, valid := p.jobApprovalQuery()
	if !valid || (req.Name != "" && req.Name != p.Metadata.Name) || ctx.Err() != nil ||
		(req.Operation == "CREATE" && (req.User.Username != NativeJobCreator || req.User.UID != h.nativeJobs.creatorUID)) {
		return nil, nil, errors.New("native Job Pod requires the verified creator and exact controlling Job")
	}
	if req.Operation == "UPDATE" {
		previous, valid := old.jobApprovalQuery()
		if !valid || previous != query {
			return nil, nil, errors.New("native Job Pod coordinates are immutable")
		}
	}
	approval, err := h.nativeJobs.resolver(ctx, query)
	if err != nil || ctx.Err() != nil || approval == nil || approval.Job == nil || !approval.valid() ||
		approval.Job.Name != query.JobName || approval.Job.Creator != NativeJobCreator || approval.Job.CreatorUID != h.nativeJobs.creatorUID {
		return nil, nil, errors.New("native Job Pod requires its protected launch approval")
	}
	if err := approval.Job.checkAdmission(p, old, req); err != nil {
		return nil, nil, err
	}
	patch, err := p.checkDirect(h.carrierImage, *approval, mutate)
	return patch, approval, err
}

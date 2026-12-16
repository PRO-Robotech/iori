// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const deploymentEnvironmentLabel = "iori.pro-robotech.io/environment-id"

// DirectDeploymentApprovalQuery carries the Pod's canonical lookup hints.
// The resolver derives the trusted scope from the live ReplicaSet and
// Deployment, then compares it with these coordinates.
type DirectDeploymentApprovalQuery struct {
	Namespace            string `json:"namespace"`
	ServiceAccount       string `json:"serviceAccount"`
	EnvironmentID        string `json:"environmentId"`
	ReplicaSetName       string `json:"replicaSetName"`
	ReplicaSetUID        string `json:"replicaSetUid"`
	ProfileID            string `json:"profileId"`
	ProfileDigest        string `json:"profileDigest"`
	LaunchPlanDigest     string `json:"launchPlanDigest"`
	AssignmentGeneration string `json:"assignmentGeneration"`
	Revision             string `json:"revision"`
}

func (q DirectDeploymentApprovalQuery) valid() bool {
	return ids.IsValid(q.Namespace, "acc") && jwsv1.ValidApplicationID(q.ServiceAccount) &&
		jwsv1.ValidEnvironmentID(q.EnvironmentID) && jwsv1.ValidID(q.ProfileID) &&
		workloaddelivery.ValidMaterialDigest(q.ProfileDigest) && workloaddelivery.ValidMaterialDigest(q.LaunchPlanDigest) &&
		positiveDecimal(q.AssignmentGeneration) && positiveDecimal(q.Revision) &&
		workloaddelivery.ValidConfigMapName(q.ReplicaSetName) && jwsv1.ValidJTI(q.ReplicaSetUID)
}

// DirectDeploymentApprovalResolver reads an already approved launch for the
// live controller chain. A missing result or an error denies admission.
// The lookup is read-only and is also used for server dry-run.
type DirectDeploymentApprovalResolver func(context.Context, DirectDeploymentApprovalQuery) (*DirectApproval, error)

func (p pod) deploymentApprovalQuery() (DirectDeploymentApprovalQuery, bool) {
	profile, plan := p.profileKey(), p.planKey()
	owner, found := p.controllingOwner()
	if p.Spec.RestartPolicy != "Always" || !found || owner.APIVersion != "apps/v1" || owner.Kind != "ReplicaSet" {
		return DirectDeploymentApprovalQuery{}, false
	}
	query := DirectDeploymentApprovalQuery{
		Namespace: profile.workload.namespace, ServiceAccount: profile.workload.serviceAccount,
		EnvironmentID:  p.Metadata.Labels[deploymentEnvironmentLabel],
		ReplicaSetName: owner.Name, ReplicaSetUID: owner.UID, ProfileID: profile.profileID,
		ProfileDigest: plan.profileDigest, LaunchPlanDigest: plan.launchPlanDigest,
		AssignmentGeneration: plan.assignmentGeneration, Revision: plan.revision,
	}
	return query, query.valid()
}

func (h *handler) checkDeploymentApproval(ctx context.Context, p, old pod, req request, mutate bool) ([]patchOperation, error) {
	query, valid := p.deploymentApprovalQuery()
	if !valid || (req.Name != "" && req.Name != p.Metadata.Name) || ctx.Err() != nil {
		return nil, errors.New("invalid direct Deployment Pod coordinates")
	}
	if req.Operation == "CREATE" && h.deploymentActor != nil &&
		(!jwsv1.ValidJTI(req.User.UID) || h.deploymentActor(ctx, req.User.Username, req.User.UID) != nil || ctx.Err() != nil) {
		return nil, errors.New("direct Deployment Pod requires the verified ReplicaSet controller")
	}
	if req.Operation == "UPDATE" {
		previous, valid := old.deploymentApprovalQuery()
		if !valid || previous != query {
			return nil, errors.New("direct Deployment Pod coordinates are immutable")
		}
	}
	approved, err := h.deployments(ctx, query)
	if err != nil || ctx.Err() != nil || approved == nil || approved.Job != nil || !approved.valid() ||
		approved.profileKey() != p.profileKey() || approved.planKey() != p.planKey() {
		return nil, errors.New("direct Deployment workload delivery requires an approved launch")
	}
	return p.checkDirect(h.carrierImage, *approved, mutate)
}

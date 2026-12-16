// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type deploymentPodApprovalKey struct{}

type deploymentPodApprovalMemo struct {
	query    launchadmission.DirectDeploymentApprovalQuery
	selected directDeploymentSelection
}

// withDeploymentPodApproval shares a verified lookup only within one
// kube-apiserver AdmissionReview. Each retry starts with an empty memo.
func withDeploymentPodApproval(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), deploymentPodApprovalKey{}, &deploymentPodApprovalMemo{})
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
}

func deploymentPodApprovalIn(ctx context.Context) *deploymentPodApprovalMemo {
	memo, _ := ctx.Value(deploymentPodApprovalKey{}).(*deploymentPodApprovalMemo)
	return memo
}

func (w *loadedAssignmentInstallationWorkload) registerDeploymentPod(ctx context.Context, candidate launchadmission.DeploymentPodCandidate) error {
	lookup := w.deploymentApproval()
	if lookup == nil {
		return workloadfence.ErrUnavailable
	}
	return lookup.registerPod(ctx, candidate)
}

func (r *assignmentDeploymentApproval) registerPod(ctx context.Context, candidate launchadmission.DeploymentPodCandidate) error {
	if ctx == nil || ctx.Err() != nil || r.record == nil {
		return workloadfence.ErrUnavailable
	}
	memo := deploymentPodApprovalIn(ctx)
	if memo == nil || memo.selected.plan.InstallationID == "" || candidate.Query != memo.query {
		return workloadfence.ErrDenied
	}
	current, _, err := r.selectDeployment(ctx, candidate.Query)
	if err != nil {
		return err
	}
	if current != memo.selected {
		return workloadfence.ErrStale
	}
	plan, native := current.plan, current.native
	scope := FenceScope{Kind: plan.Target.Kind, TargetID: plan.Target.TargetID, Mechanism: "fenced_at_owner"}
	key, err := loadEffectProofKey(r.effect.Proofs, r.effect.Signer, scope, "workload")
	if err != nil {
		return err
	}
	defer clear(key)
	data, err := launchadmission.SignDeploymentPodWitness(launchadmission.DeploymentPodWitness{
		Candidate: candidate, InstallationID: plan.InstallationID, ClusterID: native.Object.ClusterID,
		ProjectID: plan.Scope.Address.ProjectID, TargetID: plan.Target.TargetID, ComponentID: plan.ComponentID,
		ProtectedTargetsDigest: plan.Scope.ProtectedTargetsDigest, NamespaceUID: native.Object.NamespaceUID,
		ServiceAccountUID: native.ServiceAccountUID, DeploymentUID: native.Object.UID,
		KanameServiceAccountID: current.enrollment.serviceAccountID, KanameClientID: current.enrollment.clientID,
	}, key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.record(ctx, workloadplans.DeploymentPodAdmission{
		Selection: plan, ClusterID: native.Object.ClusterID, PodUID: candidate.PodUID, Data: data,
	})
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

// DeploymentPodWitnessReader uses the installed owner's read channel to fetch
// fresh evidence of the immutable signed CREATE witness for one exact Pod.
// It returns nil for an authoritative absence and an error for an uncertain read.
type DeploymentPodWitnessReader interface {
	ReadDeploymentPodWitness(ctx context.Context, installationID, clusterID, podUID string) ([]byte, error)
}

// DeploymentPodWitnessConfig installs a witness reader and pins the trusted
// admission owner's signing key for the selected Deployment profile.
type DeploymentPodWitnessConfig struct {
	Reader    DeploymentPodWitnessReader
	PublicKey ed25519.PublicKey
}

func newDeploymentPodWitnessObserver(kube kubeobserve.PodProvenanceConfig, witness DeploymentPodWitnessConfig) (*DeploymentPodObserver, error) {
	if !installedApprovalReaders(witness.Reader) || len(witness.PublicKey) != ed25519.PublicKeySize {
		return nil, ErrApprovalUnavailable
	}
	observer, err := newDeploymentPodObserver(kube)
	if err != nil {
		return nil, err
	}
	witness.PublicKey = slices.Clone(witness.PublicKey)
	observer.witness = &witness
	return observer, nil
}

type observedDeploymentPod struct {
	// Approval.AuditID is the existing correlation field. For a typed witness
	// the value is the AdmissionReview UID.
	correlationID, replicaSetUID, deploymentUID string
}

func (o *DeploymentPodObserver) observeForDelivery(ctx context.Context, query ApprovalQuery, approved *deploymentrender.ApprovedLaunch,
	witness *launchadmission.DeploymentPodWitness,
) (*observedDeploymentPod, error) {
	if o.witness != nil {
		if witness == nil {
			return nil, nil
		}
		return o.observeWitnessedPod(ctx, approved, *witness)
	}
	birth, err := o.Observe(ctx, query, approved)
	if birth == nil || err != nil {
		return nil, err
	}
	return &observedDeploymentPod{correlationID: birth.AuditID, replicaSetUID: string(birth.Controller.UID),
		deploymentUID: string(birth.Deployment.UID)}, nil
}

func (o *DeploymentPodObserver) readWitness(ctx context.Context, query ApprovalQuery, approved *deploymentrender.ApprovedLaunch,
	plan WorkloadProjectionQuery,
) (*launchadmission.DeploymentPodWitness, error) {
	scope := plan.Scope
	raw, err := o.witness.Reader.ReadDeploymentPodWitness(ctx, scope.InstallationID, scope.ClusterID, query.PodUID)
	if err != nil || ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	witness, err := launchadmission.VerifyDeploymentPodWitness(raw, o.witness.PublicKey)
	if err != nil || !witnessMatchesLaunch(witness, query, plan) ||
		!approved.IsDeployment(o.deployment.Name, witness.DeploymentUID) {
		return nil, nil
	}
	return &witness, nil
}

func (o *DeploymentPodObserver) observeWitnessedPod(ctx context.Context, approved *deploymentrender.ApprovedLaunch,
	witness launchadmission.DeploymentPodWitness,
) (*observedDeploymentPod, error) {
	if ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	// The signed final shape includes the injected material. VerifyPod also
	// independently checks that material against the current approved launch.
	candidate := witness.Candidate
	owner := kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Controller: true,
		Name: candidate.Query.ReplicaSetName, UID: kubeobserve.UID(candidate.Query.ReplicaSetUID)}
	birth, err := o.pods.VerifyPersistedDeploymentPod(ctx, kubeobserve.PodProvenanceQuery{
		Name: candidate.PodName, UID: kubeobserve.UID(candidate.PodUID), Owner: owner,
		ServiceAccountName: o.deployment.ServiceAccountName, ServiceAccountUID: kubeobserve.UID(witness.ServiceAccountUID),
		FinalCreateDigest: candidate.ShapeDigest,
	}, approved.VerifyPod)
	if ctx.Err() != nil {
		return nil, ErrApprovalUnavailable
	}
	if errors.Is(err, kubeobserve.ErrPodProvenanceMismatch) || errors.Is(err, kubeobserve.ErrPodShapeMismatch) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrApprovalUnavailable
	}
	return &observedDeploymentPod{correlationID: candidate.AdmissionUID, replicaSetUID: string(birth.Controller.UID),
		deploymentUID: string(birth.Deployment.UID)}, nil
}

func witnessMatchesLaunch(w launchadmission.DeploymentPodWitness, query ApprovalQuery, plan WorkloadProjectionQuery) bool {
	scope := plan.Scope
	q := w.Candidate.Query
	return w.InstallationID == scope.InstallationID && w.ClusterID == scope.ClusterID &&
		w.ProjectID == scope.ProjectID && w.TargetID == plan.FenceTargetID && w.ComponentID == scope.ComponentID &&
		w.ProtectedTargetsDigest == plan.ProtectedTargetsDigest && w.NamespaceUID == scope.NamespaceUID &&
		w.KanameServiceAccountID == plan.ServiceAccountID && w.KanameClientID == plan.ClientID &&
		w.ServiceAccountUID == scope.ServiceAccountUID && w.Candidate.PodName == query.PodName &&
		w.Candidate.PodUID == query.PodUID && q.Namespace == scope.AccountID && q.ServiceAccount == scope.ApplicationID &&
		q.EnvironmentID == scope.EnvironmentID && q.ProfileID == scope.ProfileID && q.ProfileDigest == scope.ProfileDigest &&
		q.LaunchPlanDigest == scope.LaunchPlanDigest && q.AssignmentGeneration == scope.AssignmentGeneration &&
		q.Revision == scope.Revision
}

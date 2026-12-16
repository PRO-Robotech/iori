// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func (cfg vaultWorkloadRouteConfiguration) openNativeGuardObservation(ctx context.Context, guard, observation vaultkv.Endpoint,
	reservedPeers []string, identities []vaultRouteIdentity,
) (vaultpath.NativeWorkloadScopeResolver, func(), error) {
	profile := protectedObservationProfile{ID: cfg.Proof.ProfileID, Digest: cfg.Proof.ProfileDigest, VaultAudience: cfg.Kaname.Audience}
	reader, err := cfg.NativeObservation.open(ctx, cfg.InstallationID, cfg.Proof.ClusterID, cfg.KanameIssuer,
		profile, observation, cfg.Timeout.Value(), reservedPeers, identities)
	if err != nil {
		return nil, nil, err
	}
	resolve := func(ctx context.Context, approval workloadgrant.Approval) (vaultpath.NativeWorkloadScope, error) {
		var resolved vaultpath.NativeWorkloadScope
		read, err := reader.resolve(ctx, approval.Query.PodUID)
		if read == nil || err != nil {
			return resolved, err
		}
		if !read.matchesApproval(approval) {
			return resolved, nil
		}
		observer, err := read.observer()
		if err != nil {
			return resolved, err
		}
		resolved.Close = observer.CloseIdleConnections
		resolved.Projection, err = workloadfederation.NewNativeWorkloadRouteObserver(guard, observer, cfg.Kaname.Audience)
		return resolved, err
	}
	return resolve, reader.close, nil
}

func (r *nativeDeploymentRead) matchesApproval(approval workloadgrant.Approval) bool {
	witness := r.witness
	candidate, q := witness.Candidate, witness.Candidate.Query
	scope := workloaddelivery.Scope{
		InstallationID: r.installation, ClusterID: r.cluster, AccountID: q.Namespace, ProjectID: witness.ProjectID,
		ApplicationID: q.ServiceAccount, EnvironmentID: q.EnvironmentID, ComponentID: witness.ComponentID,
		NamespaceUID: witness.NamespaceUID, ServiceAccountUID: witness.ServiceAccountUID, ProfileID: q.ProfileID,
		ProfileDigest: q.ProfileDigest, LaunchPlanDigest: q.LaunchPlanDigest, AssignmentGeneration: q.AssignmentGeneration,
		Revision: q.Revision, VaultNamespace: r.endpoint.Namespace,
	}
	return approval.MatchesJob("") && approval.Scope == scope &&
		approval.FenceTargetID == witness.TargetID && approval.ProtectedTargetsDigest == witness.ProtectedTargetsDigest &&
		approval.AuditID == candidate.AdmissionUID && approval.PodOwnerUID == q.ReplicaSetUID && approval.RootControllerUID == witness.DeploymentUID &&
		approval.Query.PodName == candidate.PodName && approval.Query.PodUID == candidate.PodUID &&
		approval.ServiceAccountID == witness.KanameServiceAccountID && approval.ClientID == witness.KanameClientID &&
		approval.VaultAudience == r.profile.VaultAudience && approval.ProfileTokenAudience == r.config.SubjectTokenAudience
}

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

func (cfg vaultWorkloadRouteConfiguration) openNativeGuardObservation(ctx context.Context, observation vaultkv.Endpoint,
	reservedPeers []string, identities []vaultRouteIdentity,
) (*nativeWorkloadObservation, error) {
	profile := protectedObservationProfile{ID: cfg.Proof.ProfileID, Digest: cfg.Proof.ProfileDigest, VaultAudience: cfg.Kaname.Audience}
	return cfg.NativeObservation.open(ctx, cfg.InstallationID, cfg.Proof.ClusterID, cfg.KanameIssuer,
		profile, observation, cfg.Timeout.Value(), reservedPeers, identities)
}

func (reader *nativeWorkloadObservation) guardResolver(guard vaultkv.Endpoint) vaultpath.NativeWorkloadScopeResolver {
	return func(ctx context.Context, approval workloadgrant.Approval) (vaultpath.NativeWorkloadScope, error) {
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
		resolved.Projection, err = workloadfederation.NewNativeWorkloadRouteObserver(guard, observer, reader.profile.VaultAudience)
		return resolved, err
	}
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

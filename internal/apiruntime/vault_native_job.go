// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type vaultJobAssignmentReader interface {
	ReadInstallationJobTarget(context.Context, service.VaultWorkloadInstallation, store.Address) (*ioriv1.ControllerTarget, error)
}

func (r nativeWorkloadProjection) readJobTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	reader, ok := r.assignments.(vaultJobAssignmentReader)
	if !ok || ctx == nil || ctx.Err() != nil || r.config.JobTargetID == "" {
		return nil, vaultkv.ErrUnavailable
	}
	pin := r.config.Installation
	pin.TargetID = r.config.JobTargetID
	first, err := reader.ReadInstallationJobTarget(ctx, pin, address)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if first == nil {
		return nil, nil
	}
	identity := first.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	if identity.GetClusterId() != r.cluster || identity.GetAudience() != r.audience || expires == nil || expires.CheckValid() != nil ||
		!time.Now().Before(expires.AsTime()) {
		return nil, vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, expires.AsTime())
	defer cancel()
	allowed, err := r.subjects.CheckSubject(ctx, "service_account:"+pin.ControllerSubjectID,
		"iori_environment:"+address.EnvironmentID, "v_readcontrollertarget")
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !allowed {
		return nil, nil
	}
	current, err := reader.ReadInstallationJobTarget(ctx, pin, address)
	if err != nil || ctx.Err() != nil || !proto.Equal(current, first) {
		return nil, vaultkv.ErrUnavailable
	}
	return current, nil
}

// The current workload fence of the same application provides the enrolled
// Namespace and ServiceAccount lifetimes for a new Job environment.
func (r nativeWorkloadProjection) observeJobCandidates(ctx context.Context, page []service.VaultWorkloadCandidate,
	resolved []*vaultgrant.NativeWorkloadCandidate, unavailable []bool,
) error {
	identities := make(map[store.Address]vaultgrant.RuntimeBindingIdentity)
	uncertain := make(map[store.Address]bool)
	for _, candidate := range resolved {
		if candidate == nil {
			continue
		}
		id := candidate.Identity
		app := store.Address{AccountID: id.AccountID, ProjectID: id.ProjectID, ApplicationID: id.ApplicationID}
		id.EnvironmentID, id.ComponentID = "", ""
		if current, found := identities[app]; found && current != id {
			uncertain[app] = true
		}
		identities[app] = id
	}
	var jobs errgroup.Group
	jobs.SetLimit(4)
	for i, candidate := range page {
		if candidate.JobComponentID == "" {
			continue
		}
		app := candidate.Address
		app.EnvironmentID = ""
		identity, exists := identities[app]
		if r.config.JobTargetID == "" || uncertain[app] {
			unavailable[i] = true
			continue
		}
		if !exists {
			continue
		}
		jobs.Go(func() error {
			target, err := r.readJobTarget(ctx, candidate.Address)
			if err != nil {
				unavailable[i] = true
				return nil
			}
			if target == nil {
				return nil
			}
			job, live := target.GetTarget(), target.GetLiveWorkloadIdentity()
			components := target.GetCurrent().GetSpec().GetComponents()
			if job.GetGeneration() != candidate.Generation || job.GetRevision() != candidate.Revision ||
				target.GetProtectedTargetsDigest() != candidate.TargetsDigest || len(components) != 1 ||
				components[0].GetComponentId() != candidate.JobComponentID ||
				live.GetClusterId() != identity.ClusterID || identity.ClientID != live.GetClientId() ||
				identity.SubjectID != "service_account:"+live.GetServiceAccountId() {
				unavailable[i] = true
				return nil
			}
			identity.EnvironmentID, identity.ComponentID = candidate.Address.EnvironmentID, candidate.JobComponentID
			resolved[i] = &vaultgrant.NativeWorkloadCandidate{Identity: identity,
				JobTargetID: r.config.JobTargetID, Generation: candidate.Generation, Revision: candidate.Revision}
			return nil
		})
	}
	if jobs.Wait() != nil || ctx.Err() != nil {
		return vaultkv.ErrUnavailable
	}
	return nil
}

func (r nativeWorkloadProjection) readJobBindingTarget(ctx context.Context, id vaultgrant.RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) {
	address := store.Address{AccountID: id.AccountID, ProjectID: id.ProjectID, ApplicationID: id.ApplicationID, EnvironmentID: id.EnvironmentID}
	target, err := r.readJobTarget(ctx, address)
	if err != nil || target == nil {
		return nil, err
	}
	app := vaultgrant.NativeWorkloadApplication{AccountID: id.AccountID, ProjectID: id.ProjectID, ApplicationID: id.ApplicationID}
	page, err := r.listApplication(ctx, app)
	if err != nil || len(page.UnavailableApplications) != 0 {
		return nil, vaultkv.ErrUnavailable
	}
	var accepted bool
	for _, candidate := range page.Candidates {
		if candidate.Identity.EnvironmentID == id.EnvironmentID {
			accepted = candidate.Identity == id && candidate.JobTargetID == r.config.JobTargetID &&
				candidate.Generation == target.GetTarget().GetGeneration() && candidate.Revision == target.GetTarget().GetRevision()
			break
		}
	}
	if !accepted {
		return nil, nil
	}
	latest, err := r.readJobTarget(ctx, address)
	if err != nil || !proto.Equal(latest, target) {
		return nil, vaultkv.ErrUnavailable
	}
	return latest, ctx.Err()
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// WorkloadIdentityReader verifies the currently installed namespace and
// ServiceAccount incarnations against the pinned Kubernetes API.
type WorkloadIdentityReader interface {
	Check(context.Context, kubeobserve.ProfileIdentityQuery) error
}

type managedDeploymentACL struct {
	renderer             *deploymentrender.Renderer
	identity             WorkloadIdentityReader
	query                kubeobserve.ProfileIdentityQuery
	fenceIdentity        workloadfence.WorkloadIdentity
	subjectTokenAudience string
}

// NewManagedDeploymentACLSlot supplies a reconcile-only slot for managed KV
// bindings. It cannot supply a workload projection or authorize token issuance.
// A nil identity reader requires both fence observations to prove the complete
// Kubernetes lifetime pinned by the slot and renderer.
func NewManagedDeploymentACLSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	targets workloadfederation.ActiveTargetReader, fence effectreadback.WorkloadFenceReader, identity WorkloadIdentityReader,
	render deploymentrender.Config, audience string, database DatabaseBindingAuthority,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings, database)
	key := workloadfence.Key{InstallationID: config.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	if slot == nil || pin.ControllerID != "" || targets == nil || fence == nil ||
		render.Key != key || render.ComponentID != pin.ComponentID || render.Object.ClusterID != pin.ClusterID ||
		render.Object.NamespaceUID != pin.NamespaceUID || render.ServiceAccountUID != pin.ServiceAccountUID ||
		!jwsv1.ValidJTI(render.Object.UID) || !render.ReadOnlyRootFilesystem || render.RuntimeClassName == "" ||
		!workloaddelivery.ValidFederatedAudiences(audience, pin.FederationAudience, pin.VaultAudience) {
		return nil, ErrProjectionUnavailable
	}
	fenceIdentity := workloadfence.WorkloadIdentity{ClusterID: pin.ClusterID, NamespaceUID: pin.NamespaceUID,
		DeploymentUID: render.Object.UID, ServiceAccountUID: pin.ServiceAccountUID}
	if identity == nil && !fenceIdentity.Valid() {
		return nil, ErrProjectionUnavailable
	}
	renderer, err := deploymentrender.New(render)
	if err != nil {
		return nil, err
	}
	slot.deploy = &deploymentProjectionDependencies{targets: targets, fence: fence, managedACL: &managedDeploymentACL{
		renderer: renderer, identity: identity, fenceIdentity: fenceIdentity, subjectTokenAudience: audience,
		query: kubeobserve.ProfileIdentityQuery{ClusterID: pin.ClusterID, AccountID: pin.Address.AccountID, ApplicationID: pin.Address.ApplicationID,
			NamespaceUID: kubeobserve.UID(pin.NamespaceUID), ServiceAccountUID: kubeobserve.UID(pin.ServiceAccountUID)},
	}}
	return slot, nil
}

func (s *WorkloadSlot) managedDeploymentRules(ctx context.Context) ([]vaultgrant.ACLProfile, error) {
	current, err := s.managedDeployment(ctx)
	if current == nil {
		return nil, err
	}
	return current.rules, err
}

func (s *WorkloadSlot) managedDeployment(ctx context.Context) (*workloadCurrent, error) {
	selection, err := s.selectDeployment(ctx)
	if err != nil || selection == nil {
		if err == nil && s.deploy.managedACL.identity == nil {
			err = ErrProjectionUnavailable
		}
		return nil, err
	}
	target := proto.CloneOf(selection.target)
	deps, pin := s.deploy.managedACL, s.pin
	query := effectreadback.WorkloadFenceQuery{InstallationID: s.key.InstallationID, Scope: selection.scope, Target: selection.workload}
	opening, err := s.readManagedACLFence(ctx, query)
	if err != nil {
		return nil, err
	}
	if deps.identity != nil {
		if err := deps.identity.Check(ctx, deps.query); err != nil {
			return nil, managedACLIdentityError(ctx, err)
		}
	}

	// The database binding authority needs an approved plan and sealed
	// delivery material. ResolveNativeBindings rejects a DB binding when its
	// corroborated metadata is absent. Drop this slot's earlier managed rules
	// while waiting for a supported binding set.
	bindings, rendered, err := deploymentrender.ResolveNativeBindings(pin.Address, pin.ComponentID, s.config.Endpoint, nil, target, nil)
	if errors.Is(err, workloadfence.ErrUnavailable) {
		if deps.identity == nil {
			return nil, ErrProjectionUnavailable
		}
		return nil, nil
	}
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	scope, digest, err := deps.renderer.DeriveNativeLaunchPlan(ctx, workloadfence.Key{
		InstallationID: s.key.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address,
	}, target, deploymentrender.NativeLaunchInputs{Bindings: bindings, Render: rendered, SubjectTokenAudience: deps.subjectTokenAudience,
		FederationTokenAudience: pin.FederationAudience, VaultAudience: pin.VaultAudience})
	if err != nil || scope != selection.scope {
		return nil, ErrProjectionUnavailable
	}
	current := &workloadCurrent{scope: s.deliveryScope(scope, digest)}
	if !current.scope.Valid() || !readWorkloadRules(current, pin.Address, s.config, bindings, rendered) || len(current.database) != 0 {
		return nil, ErrProjectionUnavailable
	}
	allowed, err := s.authorizeManagedBindings(ctx, current)
	if err != nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if !allowed && deps.identity != nil {
		return nil, nil
	}

	if deps.identity != nil {
		if err := deps.identity.Check(ctx, deps.query); err != nil {
			return nil, managedACLIdentityError(ctx, err)
		}
	}
	closing, err := s.readManagedACLFence(ctx, query)
	if err != nil || closing.InventoryDigest != opening.InventoryDigest || closing.ReadAt.Before(opening.ReadAt) {
		return nil, ErrProjectionUnavailable
	}
	latest, err := s.selectDeployment(ctx)
	if err != nil || latest == nil || latest.scope != selection.scope || !proto.Equal(target, latest.target) {
		return nil, ErrProjectionUnavailable
	}
	if !allowed {
		return nil, nil
	}
	return current, nil
}

func (s *WorkloadSlot) readManagedACLFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	start := time.Now()
	fence, err := s.deploy.fence.ReadWorkloadFence(ctx, query)
	deps := s.deploy.managedACL
	const clockTolerance = 5 * time.Second
	if err != nil || ctx.Err() != nil || !workloaddelivery.ValidMaterialDigest(fence.InventoryDigest) ||
		fence.MeasuredAt.IsZero() || fence.ReadAt.Before(fence.MeasuredAt) || !jwsv1.ValidID(fence.SnapshotID) ||
		fence.ReadAt.Before(start.Add(-clockTolerance)) || fence.ReadAt.After(time.Now().Add(clockTolerance)) ||
		(deps.identity == nil && fence.WorkloadIdentity != deps.fenceIdentity) {
		return effectreadback.WorkloadFenceObservation{}, ErrProjectionUnavailable
	}
	return fence, nil
}

func managedACLIdentityError(ctx context.Context, err error) error {
	if ctx.Err() == nil && errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
		return nil
	}
	return ErrProjectionUnavailable
}

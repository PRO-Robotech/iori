//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The target read authenticates the exact installation assignment and its
// live workload enrollment, for example via dborderbridge.InstallationRegistry.ReadTarget.
type databaseMetadataTargetRead func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error)

type databaseMetadataWorkloadProfiles struct {
	installation, cluster, vaultNamespace string
	profile                               dbordereffect.DatabaseComponentProfile
	readTarget                            databaseMetadataTargetRead
	fence                                 effectreadback.WorkloadFenceReader
	plans                                 effectreadback.ApprovedWorkloadPlanReader
	verifyMaterial                        func(workloadfence.Key, string, workloadfence.WorkloadIdentity, workloadPreparationSelection) (effectreadback.WorkloadProfileVerifier, error)
}

// databaseMetadataWorkloadResolver shares the already opened guard's read-side
// material. The guard owner must outlive the database metadata listener.
func (o *nativeWorkloadObservation) databaseMetadataWorkloadResolver(component string, database vaultkv.Endpoint,
	readTarget databaseMetadataTargetRead,
) (DatabaseMetadataWorkloadResolver, error) {
	if o == nil || readTarget == nil || o.materialReader == nil || o.fence == nil || o.plans == nil ||
		!spec.ValidComponentID(component) || !slices.Contains(o.config.DatabaseMounts, database.KVMount) {
		return nil, dborderowner.ErrInvalid
	}
	expected := o.endpoint
	expected.KVMount = database.KVMount
	if database != expected || database.Validate() != nil {
		return nil, dborderowner.ErrInvalid
	}
	profiles := &databaseMetadataWorkloadProfiles{
		installation: o.installation, cluster: o.cluster, vaultNamespace: o.endpoint.Namespace,
		profile: dbordereffect.DatabaseComponentProfile{
			OwnerID: o.config.TargetID, TargetID: o.config.TargetID, ComponentID: component,
			ProfileID: o.profile.ID, ProfileDigest: o.profile.Digest, VaultAudience: o.profile.VaultAudience,
			FederationAudience: o.issuer, Material: o.materialReader, PreparationIdentity: o.materialReader,
		},
		readTarget: readTarget, fence: o.fence, plans: o.plans, verifyMaterial: o.databasePlanMaterialVerifier,
	}
	return profiles.resolve, nil
}

func (p *databaseMetadataWorkloadProfiles) resolve(ctx context.Context, selector workloaddelivery.Scope) (dbordereffect.DatabaseComponentProfile, error) {
	var empty dbordereffect.DatabaseComponentProfile
	if ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	profile := p.profile
	if (!selector.Valid() && !selector.ValidForPreparation()) ||
		selector.InstallationID != p.installation || selector.ClusterID != p.cluster || selector.VaultNamespace != p.vaultNamespace ||
		selector.ComponentID != profile.ComponentID || selector.ProfileID != profile.ProfileID || selector.ProfileDigest != profile.ProfileDigest {
		return empty, dborderowner.ErrNotFound
	}
	scope := databaseMetadataWorkloadScope(selector)
	key := workloadfence.Key{InstallationID: p.installation, OwnerID: profile.OwnerID, TargetID: profile.TargetID, Address: scope.Address}
	reader := &databaseMetadataWorkloadRead{profiles: p, scope: scope, key: key, launchDigest: selector.LaunchPlanDigest}
	target, err := p.readTarget(ctx, scope)
	switch {
	case ctx.Err() != nil:
		return empty, dborderowner.ErrUnavailable
	case errors.Is(err, dborderowner.ErrNotFound), errors.Is(err, dborderowner.ErrDenied):
		return empty, dborderowner.ErrNotFound
	case err != nil:
		return empty, dborderowner.ErrUnavailable
	}
	current, active := currentPreparationScope(key, target)
	if !active || selector.AssignmentGeneration != strconv.FormatInt(current.AssignmentGeneration, 10) ||
		selector.Revision != strconv.FormatInt(current.SpecRevision, 10) {
		return empty, dborderowner.ErrNotFound
	}
	reader.enrollment, err = currentWorkloadPreparationSelection(target, p.cluster, profile.VaultAudience)
	if err != nil {
		return empty, dborderowner.ErrNotFound
	}
	reader.specDigest = target.GetCurrent().GetSpecDigest()
	reader.selection = effectreadback.WorkloadProfileQuery{
		InstallationID: p.installation, Scope: current, ComponentID: profile.ComponentID, ProfileID: profile.ProfileID,
		Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID},
	}
	fence, err := p.fence.ReadWorkloadFence(ctx, reader.fenceQuery())
	if err != nil || ctx.Err() != nil || !fence.WorkloadIdentity.Valid() || fence.WorkloadIdentity.ClusterID != p.cluster {
		return empty, dborderowner.ErrUnavailable
	}
	reader.identity = fence.WorkloadIdentity
	if reader.identity.NamespaceUID != selector.NamespaceUID || reader.identity.ServiceAccountUID != selector.ServiceAccountUID {
		return empty, dborderowner.ErrNotFound
	}
	profile.Targets, profile.Launch = reader, reader
	return profile, nil
}

type databaseMetadataWorkloadRead struct {
	profiles     *databaseMetadataWorkloadProfiles
	scope        dborderowner.Scope
	key          workloadfence.Key
	selection    effectreadback.WorkloadProfileQuery
	enrollment   workloadPreparationSelection
	identity     workloadfence.WorkloadIdentity
	specDigest   string
	launchDigest string
}

func (r *databaseMetadataWorkloadRead) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if ctx == nil || ctx.Err() != nil || environmentID != r.key.Address.EnvironmentID {
		return nil, dborderowner.ErrUnavailable
	}
	target, err := r.profiles.readTarget(ctx, r.scope)
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	scope, active := currentPreparationScope(r.key, target)
	enrollment, err := currentWorkloadPreparationSelection(target, r.profiles.cluster, r.profiles.profile.VaultAudience)
	if !active || scope != r.selection.Scope || target.GetCurrent().GetSpecDigest() != r.specDigest ||
		err != nil || enrollment != r.enrollment {
		return nil, dborderowner.ErrUnavailable
	}
	return target, nil
}

func (r *databaseMetadataWorkloadRead) fenceQuery() effectreadback.WorkloadFenceQuery {
	return effectreadback.WorkloadFenceQuery{
		InstallationID: r.key.InstallationID, Scope: r.selection.Scope, Target: r.selection.Target,
	}
}

func (r *databaseMetadataWorkloadRead) readFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	fence, err := r.profiles.fence.ReadWorkloadFence(ctx, query)
	if err != nil || fence.WorkloadIdentity != r.identity {
		return effectreadback.WorkloadFenceObservation{}, dborderowner.ErrUnavailable
	}
	return fence, nil
}

func (r *databaseMetadataWorkloadRead) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, component, profile string,
	observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	if observe == nil || key != r.key || component != r.selection.ComponentID || profile != r.selection.ProfileID || r.launchDigest == "" {
		return dborderowner.ErrUnavailable
	}
	target, err := r.GetTarget(ctx, key.Address.EnvironmentID)
	if err != nil {
		return err
	}
	verify, err := r.profiles.verifyMaterial(key, component, r.identity, r.enrollment)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	saved, err := effectreadback.ReadFencedApprovedWorkloadPlan(ctx, r.selection, r.profiles.plans,
		func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
			if plan.LaunchPlanDigest != r.launchDigest {
				return false, nil
			}
			return verify(ctx, plan)
		}, r.readFence,
		func(ctx context.Context, query effectreadback.WorkloadFenceQuery, _ effectreadback.WorkloadPlanMaterialObservation) (effectreadback.WorkloadFenceObservation, error) {
			return r.readFence(ctx, query)
		})
	if saved == nil || err != nil {
		return err
	}
	plan, err := saved.Plan()
	if err != nil {
		return err
	}
	return observe(ctx, target, plan)
}

func (o *nativeWorkloadObservation) databasePlanMaterialVerifier(key workloadfence.Key, component string,
	identity workloadfence.WorkloadIdentity, enrolled workloadPreparationSelection,
) (effectreadback.WorkloadProfileVerifier, error) {
	address := key.Address
	effect := workloadEffectConfiguration{
		Render: o.config.Render,
		Slot: effectSlot{ComponentID: component, ServiceAccountUID: identity.ServiceAccountUID,
			SelectorLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID}},
	}
	object := workloadfence.Object{ClusterID: identity.ClusterID, Namespace: address.AccountID, NamespaceUID: identity.NamespaceUID,
		Name: address.EnvironmentID, UID: identity.DeploymentUID}
	renderer, err := deploymentrender.New(effect.rendererConfig(key, object, o.images, nil))
	if err != nil {
		return nil, err
	}
	factory, err := workloadplanapproval.NewMaterialFactory(workloadplanapproval.MaterialConfig{
		Key: key, ComponentID: component, ProfileID: o.profile.ID, ProfileDigest: o.profile.Digest,
		Identity: kubeobserve.ProfileIdentityQuery{ClusterID: identity.ClusterID, AccountID: address.AccountID,
			ApplicationID: address.ApplicationID, NamespaceUID: kubeobserve.UID(identity.NamespaceUID),
			ServiceAccountUID: kubeobserve.UID(identity.ServiceAccountUID)},
		SubjectID: "service_account:" + enrolled.serviceAccountID, ClientID: enrolled.clientID, KanameOrigin: o.issuer,
		SubjectTokenAudience: o.config.SubjectTokenAudience, FederationTokenAudience: o.issuer, VaultAudience: o.profile.VaultAudience,
		Vault: o.endpoint, DatabaseMounts: o.config.DatabaseMounts, OwnerOrigin: o.config.DeliveryOrigin,
		OwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(o.deliveryCA)), OwnerCA: o.deliveryCA, Renderer: renderer, Reader: o.materialReader,
	})
	if err != nil {
		return nil, err
	}
	return factory.Verify, nil
}

//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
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
	controller                            *nativeWorkloadObservation
}

// databaseMetadataWorkloadResolver shares the already opened guard's read-side
// material. The guard owner must outlive the database metadata listener.
func (o *nativeWorkloadObservation) databaseMetadataWorkloadResolver(component string, database vaultkv.Endpoint,
	readTarget databaseMetadataTargetRead,
) (DatabaseMetadataWorkloadResolver, error) {
	if o == nil || readTarget == nil || (o.workloadFacts == nil && o.materialReader == nil) || o.fence == nil || o.plans == nil ||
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
			FederationAudience: o.issuer,
		},
		readTarget: readTarget, fence: o.fence, plans: o.plans, verifyMaterial: o.databasePlanMaterialVerifier,
	}
	if o.workloadFacts != nil {
		profiles.controller = o
	} else {
		profiles.profile.Material = databaseMetadataLocalMaterial{o.materialReader}
		profiles.profile.PreparationIdentity = o.materialReader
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
	if controller := p.controller; controller != nil {
		object := databaseMetadataDeployment(key, reader.identity)
		pins := controller.databaseDeliveryMaterialPins(key, profile.ComponentID, reader.identity, reader.enrollment)
		source, err := controller.workloadFacts.bind(key, object, pins.Identity.ServiceAccountUID)
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		material := &databaseMetadataControllerMaterial{read: reader, object: object, pins: pins, source: source}
		profile.Material, profile.PreparationIdentity = material, material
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

type databaseMetadataLocalMaterial struct {
	reader *kubeobserve.ProfileIdentityReader
}

func (m databaseMetadataLocalMaterial) ReadApprovedDeliveryMaterial(ctx context.Context, identity kubeobserve.ProfileIdentityQuery,
	plan *effectreadback.WorkloadPlan,
) (kubeobserve.DeliveryMaterial, error) {
	return m.reader.ReadDeliveryMaterial(ctx, identity, plan.DirectDelivery.ConfigMap)
}

type databaseMetadataControllerMaterial struct {
	read   *databaseMetadataWorkloadRead
	object workloadfence.Object
	pins   workloadplanapproval.DeliveryMaterialPins
	source *installedDeploymentSource
}

func (m *databaseMetadataControllerMaterial) Check(ctx context.Context, identity kubeobserve.ProfileIdentityQuery) error {
	if ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if identity != m.pins.Identity {
		return kubeobserve.ErrProfileIdentityMismatch
	}
	state, err := m.source.client.physical(ctx, m.read.key, m.object)
	if err != nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if state.ServiceAccountUID != string(identity.ServiceAccountUID) {
		return kubeobserve.ErrProfileIdentityMismatch
	}
	return nil
}

func (m *databaseMetadataControllerMaterial) ReadApprovedDeliveryMaterial(ctx context.Context, identity kubeobserve.ProfileIdentityQuery,
	plan *effectreadback.WorkloadPlan,
) (kubeobserve.DeliveryMaterial, error) {
	if ctx == nil || ctx.Err() != nil {
		return kubeobserve.DeliveryMaterial{}, dborderowner.ErrUnavailable
	}
	if identity != m.pins.Identity || plan == nil || plan.SnapshotID == "" || plan.Scope != m.read.selection.Scope ||
		m.read.launchDigest == "" || plan.LaunchPlanDigest != m.read.launchDigest {
		return kubeobserve.DeliveryMaterial{}, kubeobserve.ErrProfileIdentityMismatch
	}
	// The approval supplies the snapshot checked under the open fence. The
	// controller confirms only its digest and the bound Deployment identity.
	raw, direct, err := workloadplanapproval.RebuildDeliveryMaterial(m.pins, plan)
	if errors.Is(err, workloadfence.ErrDenied) {
		return kubeobserve.DeliveryMaterial{}, kubeobserve.ErrProfileIdentityMismatch
	}
	if err != nil {
		return kubeobserve.DeliveryMaterial{}, dborderowner.ErrUnavailable
	}
	match, err := m.source.VerifyDeliveryMaterial(ctx, identity, direct.MaterialDigest)
	if err != nil || ctx.Err() != nil {
		return kubeobserve.DeliveryMaterial{}, dborderowner.ErrUnavailable
	}
	if !match {
		return kubeobserve.DeliveryMaterial{}, kubeobserve.ErrProfileIdentityMismatch
	}
	return kubeobserve.DeliveryMaterial{Config: raw, OwnerCA: bytes.Clone(m.pins.OwnerCA)}, nil
}

func databaseMetadataDeployment(key workloadfence.Key, identity workloadfence.WorkloadIdentity) workloadfence.Object {
	return workloadfence.Object{ClusterID: identity.ClusterID, Namespace: key.Address.AccountID, NamespaceUID: identity.NamespaceUID,
		Name: key.Address.EnvironmentID, UID: identity.DeploymentUID}
}

func (o *nativeWorkloadObservation) databaseDeliveryMaterialPins(key workloadfence.Key, component string,
	identity workloadfence.WorkloadIdentity, enrolled workloadPreparationSelection,
) workloadplanapproval.DeliveryMaterialPins {
	return workloadplanapproval.DeliveryMaterialPins{
		InstallationID: key.InstallationID, Address: key.Address, Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID},
		ComponentID: component, ProfileID: o.profile.ID, ProfileDigest: o.profile.Digest,
		Identity: kubeobserve.ProfileIdentityQuery{ClusterID: identity.ClusterID, AccountID: key.Address.AccountID,
			ApplicationID: key.Address.ApplicationID, NamespaceUID: kubeobserve.UID(identity.NamespaceUID),
			ServiceAccountUID: kubeobserve.UID(identity.ServiceAccountUID)},
		SubjectID: "service_account:" + enrolled.serviceAccountID, ClientID: enrolled.clientID, KanameOrigin: o.issuer,
		SubjectTokenAudience: o.config.SubjectTokenAudience, FederationTokenAudience: o.issuer, VaultAudience: o.profile.VaultAudience,
		Vault: o.endpoint, DatabaseMounts: o.config.DatabaseMounts, OwnerOrigin: o.config.DeliveryOrigin,
		OwnerCADigest: fmt.Sprintf("sha256:%x", sha256.Sum256(o.deliveryCA)), OwnerCA: o.deliveryCA,
	}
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
	object := databaseMetadataDeployment(key, identity)
	renderer, err := deploymentrender.New(effect.rendererConfig(key, object, o.images, nil))
	if err != nil {
		return nil, err
	}
	reader, err := o.deliveryMaterialVerifier(key, object, kubeobserve.UID(identity.ServiceAccountUID))
	if err != nil {
		return nil, err
	}
	pins := o.databaseDeliveryMaterialPins(key, component, identity, enrolled)
	factory, err := workloadplanapproval.NewMaterialFactory(workloadplanapproval.MaterialConfig{
		Key: key, ComponentID: pins.ComponentID, ProfileID: pins.ProfileID, ProfileDigest: pins.ProfileDigest, Identity: pins.Identity,
		SubjectID: pins.SubjectID, ClientID: pins.ClientID, KanameOrigin: pins.KanameOrigin,
		SubjectTokenAudience: pins.SubjectTokenAudience, FederationTokenAudience: pins.FederationTokenAudience, VaultAudience: pins.VaultAudience,
		Vault: pins.Vault, DatabaseMounts: pins.DatabaseMounts, OwnerOrigin: pins.OwnerOrigin, OwnerCADigest: pins.OwnerCADigest,
		OwnerCA: pins.OwnerCA, Renderer: renderer, Reader: reader,
	})
	if err != nil {
		return nil, err
	}
	return factory.Verify, nil
}

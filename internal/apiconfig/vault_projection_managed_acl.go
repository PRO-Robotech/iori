// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type projectionManagedDeploymentACL struct {
	DeploymentName       string                `json:"deploymentName"`
	DeploymentUID        string                `json:"deploymentUid"`
	SelectorLabels       map[string]string     `json:"selectorLabels"`
	SubjectTokenAudience string                `json:"subjectTokenAudience"`
	Render               effectRendering       `json:"render"`
	Registry             registryOwnerUpstream `json:"registry"`
	Route                *struct {
		TargetID     string `json:"targetId"`
		RouteID      string `json:"routeId"`
		RouteVersion string `json:"routeVersion"`
	} `json:"route,omitempty"`
}

func (c vaultProjectionOwnerConfig) openManagedDeploymentACL(w projectionWorkloadSlot, config vaultprojection.Config,
	pin vaultprojection.WorkloadSlotConfig, target store.FenceTarget, runtime, fenceOwner ownerhttp.Config,
	bindings vaultprojection.RuntimeBindingAuthority, database vaultprojection.DatabaseBindingAuthority,
) (*vaultprojection.WorkloadSlot, func(), error) {
	materialOwner, err := w.Material.centralOwner()
	if err != nil {
		return nil, nil, err
	}
	if _, err := w.Material.validatedPins(); err != nil {
		return nil, nil, err
	}
	native := w.Deployment.ManagedACL
	registry, render := native.Registry, native.Render
	privateFiles := []string{c.Database.DSNFile, materialOwner.TLS.KeyFile}
	if !exactHTTPSOrigin(registry.Origin) || slices.Contains([]string{
		runtime.Origin, fenceOwner.Origin, config.Endpoint.Origin, materialOwner.Origin,
	}, registry.Origin) || (registry.PasswordFile != "" && slices.Contains(privateFiles, registry.PasswordFile)) ||
		render.VaultAgentImage != "" {
		return nil, nil, errors.New("managed Deployment ACL requires a separate OCI registry and native rendering")
	}
	key := workloadfence.Key{InstallationID: config.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	object := workloadfence.Object{ClusterID: pin.ClusterID, Namespace: pin.Address.AccountID, NamespaceUID: pin.NamespaceUID,
		Name: native.DeploymentName, UID: native.DeploymentUID}
	var route *routeledger.Scope
	if native.Route != nil {
		route = &routeledger.Scope{InstallationID: key.InstallationID, Address: key.Address, TargetID: native.Route.TargetID,
			RouteID: native.Route.RouteID, RouteVersion: native.Route.RouteVersion}
	}
	identity, err := openDeliveryIdentityVerification(materialOwner, c.Timeout.Value(), config.InstallationID, pin.ClusterID,
		pin.TargetID, deliveryProjectionCaller)
	if err != nil {
		return nil, nil, err
	}
	fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: config.InstallationID, Target: target, Owner: fenceOwner,
	})
	if err != nil {
		return nil, nil, err
	}
	images, err := registry.open(c.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	identityScope := vaultgrant.RuntimeBindingIdentity{
		AccountID: pin.Address.AccountID, ProjectID: pin.Address.ProjectID, ApplicationID: pin.Address.ApplicationID,
		EnvironmentID: pin.Address.EnvironmentID, ClusterID: pin.ClusterID, ComponentID: pin.ComponentID,
		NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, ProfileID: pin.ProfileID,
		ProfileDigest: pin.ProfileDigest, SubjectID: "service_account:" + pin.ServiceAccountID, ClientID: pin.ClientID,
	}
	targets, err := vaultgrant.NewWorkloadTargetClient(runtime, config.InstallationID, config.ProfileDigest, identityScope, pin.TargetID)
	if err != nil {
		images.Close()
		return nil, nil, err
	}
	effect := workloadEffectConfiguration{Render: render, Slot: effectSlot{
		ComponentID: pin.ComponentID, ServiceAccountUID: pin.ServiceAccountUID, SelectorLabels: native.SelectorLabels,
	}}
	slot, err := vaultprojection.NewManagedDeploymentACLSlot(config, pin, bindings, targets, fence, identity,
		effect.rendererConfig(key, object, images, route), native.SubjectTokenAudience, database)
	if err != nil {
		images.Close()
		return nil, nil, err
	}
	return slot, images.Close, nil
}

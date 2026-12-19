// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// bindAssignmentDatabaseAuthorities joins a factory's independently enrolled
// authorities to a confirmed assignment and this installation's own pins.
// All changes are made to the local copy. The running owner still rechecks
// the installed writer and live target before enabling effects.
func (w *loadedAssignmentInstallationWorkload) bindAssignmentDatabaseAuthorities(ctx context.Context,
	registry dborderbridge.InstallationRegistry, binding dborderbridge.InstallationScopeBinding, runtime NativeDatabaseOrderRuntime,
) (NativeDatabaseOrderRuntime, error) {
	var empty NativeDatabaseOrderRuntime
	if w == nil || w.config.DatabaseOrderRegistry == nil || w.embedded == nil || w.embedded.local == nil ||
		w.embedded.local.preparation == nil || registry.Targets == nil {
		return empty, dborderowner.ErrUnavailable
	}
	owner := &runtime.Owner
	if owner.Targets != nil {
		return empty, dborderowner.ErrInvalid
	}
	vault, err := w.embedded.local.preparation.assignmentDatabaseVault(binding.Scope)
	if err != nil {
		return empty, err
	}
	path := owner.Registry.VaultPathPrefix
	suffix, underMount := strings.CutPrefix(path, vault.KVMount+"/data/")
	ref := workloaddelivery.Reference{Path: path, Version: "1"}
	if !underMount || suffix == "" || !ref.Valid() {
		return empty, dborderowner.ErrDenied
	}
	actor, _, err := w.assignmentDatabaseWriterActor(ctx)
	if err != nil {
		return empty, err
	}
	if actor.CredentialID == "" {
		return empty, dborderowner.ErrDenied
	}
	profile := w.config.DatabaseOrderRegistry
	namespace := dbordereffect.NamespaceTarget{
		Scope: binding.Scope, ClusterID: w.config.ClusterID, Namespace: databaseInfrastructureNamespace, NamespaceUID: profile.InfraNamespaceUID,
	}
	writer := dbordereffect.WriterIdentity{Username: actor.Username, UID: actor.UID}
	workload := dborderbridge.InstallationWorkloadTarget{
		TargetID: w.owner.TargetID, ComponentID: w.owner.WorkloadComponentID, RequiredPlatforms: slices.Clone(profile.RequiredPlatforms),
	}
	cnpg := &owner.CNPG
	kube := w.embedded.effect.Kubernetes
	candidate := owner.InstallationWorkload
	controller, home := registry.Targets.BoundController()
	if w.owner.Kind != "workloads" || workload.TargetID != w.embedded.pin.Target.TargetID ||
		controller != binding.ControllerID || home != binding.HomeAccountID ||
		!pinAssignmentDatabaseValue(binding.ControllerID, &owner.ControllerID) ||
		!pinAssignmentDatabaseValue(binding.HomeAccountID, &owner.ControllerHomeAccountID) ||
		!pinAssignmentDatabaseValue(workload.TargetID, &candidate.TargetID) ||
		!pinAssignmentDatabaseValue(workload.ComponentID, &candidate.ComponentID) ||
		(candidate.RequiredPlatforms != nil && !slices.Equal(candidate.RequiredPlatforms, workload.RequiredPlatforms)) {
		return empty, dborderowner.ErrDenied
	}
	if !pinAssignmentDatabaseScope(binding.Scope, &owner.Registry.Scope) ||
		!pinAssignmentDatabaseValue(namespace.ClusterID, &owner.Registry.ClusterID) ||
		!pinAssignmentDatabaseValue(namespace.NamespaceUID, &owner.Registry.NamespaceUID) ||
		!pinAssignmentDatabaseValue(kube.Origin, &cnpg.Writer.Origin) ||
		!pinAssignmentDatabaseValue(kube.CAFile, &cnpg.Writer.CAFile) ||
		!pinAssignmentDatabaseNamespaces(namespace, &cnpg.Writer.Namespace, &cnpg.Admission.Namespace,
			&cnpg.Observer.Namespace, &cnpg.Plan.Profile.Namespace, &owner.OpenBao.Material.Namespace) ||
		!pinAssignmentDatabaseWriters(writer, &cnpg.Writer.Writer, &cnpg.Admission.Writer, &cnpg.Observer.Writer, &cnpg.Plan.Profile.Writer) ||
		!pinAssignmentDatabaseOpenBao(owner, vault) {
		return empty, dborderowner.ErrDenied
	}
	owner.Targets = registry.Targets
	owner.InstallationWorkload = workload
	owner.Registry.EnvironmentScoped = true
	return runtime, nil
}

func pinAssignmentDatabaseNamespaces(pin dbordereffect.NamespaceTarget, targets ...*dbordereffect.NamespaceTarget) bool {
	for _, target := range targets {
		if !pinAssignmentDatabaseScope(pin.Scope, &target.Scope) ||
			!pinAssignmentDatabaseValue(pin.ClusterID, &target.ClusterID) ||
			!pinAssignmentDatabaseValue(pin.Namespace, &target.Namespace) ||
			!pinAssignmentDatabaseValue(pin.NamespaceUID, &target.NamespaceUID) {
			return false
		}
	}
	return true
}

func pinAssignmentDatabaseWriters(pin dbordereffect.WriterIdentity, writers ...*dbordereffect.WriterIdentity) bool {
	for _, writer := range writers {
		if !pinAssignmentDatabaseValue(pin.Username, &writer.Username) || !pinAssignmentDatabaseValue(pin.UID, &writer.UID) {
			return false
		}
	}
	return true
}

func pinAssignmentDatabaseScope(pin dborderowner.Scope, target *dborderowner.Scope) bool {
	return pinAssignmentDatabaseValue(pin.InstallationID, &target.InstallationID) &&
		pinAssignmentDatabaseValue(pin.Address.AccountID, &target.Address.AccountID) &&
		pinAssignmentDatabaseValue(pin.Address.ProjectID, &target.Address.ProjectID) &&
		pinAssignmentDatabaseValue(pin.Address.ApplicationID, &target.Address.ApplicationID) &&
		pinAssignmentDatabaseValue(pin.Address.EnvironmentID, &target.Address.EnvironmentID)
}

// A zero field may defer to an installation or canonical authority pin.
// A supplied field must agree, including fields in partial coordinates.
func pinAssignmentDatabaseValue[T comparable](pin T, values ...*T) bool {
	var empty T
	for _, value := range values {
		if *value != empty && *value != pin {
			return false
		}
	}
	for _, value := range values {
		*value = pin
	}
	return true
}

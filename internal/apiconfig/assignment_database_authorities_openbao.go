// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// The factory enrolls the writable data prefix in Registry, the audit source,
// serving key and publisher identity in Broker, and the OpenBao incarnation
// in Enrollment. Each native port consumes the same coordinates and retains
// its own credential, evidence and trust inputs.
func pinAssignmentDatabaseOpenBao(owner *dborderbridge.NativeOwnerConfig, vault vaultkv.Endpoint) bool {
	bao := &owner.OpenBao
	broker, issuer, enrollment, current, observer := &bao.Broker, &bao.NativeIssuer, &bao.Enrollment, &bao.Current, &bao.Observer
	audit := &broker.AuditClock.Source
	if !pinAssignmentDatabaseVault(vault, &owner.Registry.Vault, &broker.Vault, &audit.Vault,
		&issuer.Audit.Vault, &enrollment.Audit.Vault, &current.Audit.Vault, &observer.Audit.Vault) {
		return false
	}
	scope := owner.Registry.Scope
	for _, target := range []*dborderowner.Scope{&broker.Scope, &issuer.Scope, &enrollment.Scope, &current.Scope, &observer.Scope} {
		if !pinAssignmentDatabaseScope(scope, target) {
			return false
		}
	}
	for _, target := range []*dbordereffect.OpenBaoAuditSource{&issuer.Audit, &enrollment.Audit, &current.Audit, &observer.Audit} {
		if !pinAssignmentDatabaseValue(audit.DeviceID, &target.DeviceID) ||
			!pinAssignmentDatabaseValue(audit.DeviceEpoch, &target.DeviceEpoch) ||
			!pinAssignmentDatabaseValue(audit.NamespaceID, &target.NamespaceID) ||
			!pinAssignmentDatabaseValue(audit.MountAccessor, &target.MountAccessor) {
			return false
		}
	}
	if !pinAssignmentDatabaseValue(owner.Registry.VaultPathPrefix,
		&broker.VaultPathPrefix, &issuer.VaultPathPrefix, &enrollment.VaultPathPrefix, &current.VaultPathPrefix, &observer.VaultPathPrefix) ||
		!pinAssignmentDatabaseValue(broker.ServerSPKISHA256, &issuer.ServerSPKISHA256, &enrollment.ServerSPKISHA256) ||
		!pinAssignmentDatabaseValue(enrollment.Generation, &issuer.Generation) ||
		!pinAssignmentDatabaseValue(broker.Identity.Principal, &current.Broker.Principal, &observer.Identity.Principal) ||
		!pinAssignmentDatabaseValue(broker.Identity.UID, &current.Broker.UID, &observer.Identity.UID) ||
		!pinAssignmentDatabaseValue(broker.FingerprintKeyID, &current.FingerprintKeyID, &observer.FingerprintKeyID) ||
		!pinAssignmentDatabaseValue(broker.FingerprintKey, &current.FingerprintKey) {
		return false
	}
	issuer.EnvironmentScoped, enrollment.EnvironmentScoped, current.EnvironmentScoped, observer.EnvironmentScoped = true, true, true, true
	return true
}

func pinAssignmentDatabaseVault(pin vaultkv.Endpoint, endpoints ...*vaultkv.Endpoint) bool {
	for _, endpoint := range endpoints {
		if !pinAssignmentDatabaseValue(pin.Origin, &endpoint.Origin) ||
			!pinAssignmentDatabaseValue(pin.JWTMount, &endpoint.JWTMount) ||
			!pinAssignmentDatabaseValue(pin.KVMount, &endpoint.KVMount) ||
			!pinAssignmentDatabaseValue(pin.Namespace, &endpoint.Namespace) ||
			!pinAssignmentDatabaseValue(pin.AuthMode, &endpoint.AuthMode) {
			return false
		}
	}
	return true
}

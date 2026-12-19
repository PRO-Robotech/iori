// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// BindAssignmentDatabaseOpenBaoAudit installs the native audit enrollment
// reader after the assignment supplies the OpenBao origin and generation. It
// keeps the independent broker clock attestor under installation control.
func BindAssignmentDatabaseOpenBaoAudit(owner *dborderbridge.NativeOwnerConfig, file string,
	credential dbordereffect.OpenBaoBindingAuditCredentialSource,
) error {
	if owner == nil || owner.OpenBao.ConfirmAuditEnrollment != nil {
		return dborderowner.ErrInvalid
	}
	bao := &owner.OpenBao
	issuer, enrollment, broker := bao.NativeIssuer, bao.Enrollment, bao.Broker
	if !owner.Registry.EnvironmentScoped || !issuer.EnvironmentScoped || !enrollment.EnvironmentScoped ||
		owner.Registry.Scope != issuer.Scope || issuer.Scope != enrollment.Scope || issuer.Scope != broker.Scope ||
		owner.Registry.Vault != issuer.Audit.Vault || issuer.Audit != enrollment.Audit || issuer.Audit != broker.AuditClock.Source ||
		owner.Registry.VaultPathPrefix != issuer.VaultPathPrefix || issuer.VaultPathPrefix != enrollment.VaultPathPrefix ||
		issuer.VaultPathPrefix != broker.VaultPathPrefix ||
		issuer.Generation != enrollment.Generation || issuer.ServerSPKISHA256 != enrollment.ServerSPKISHA256 ||
		issuer.ServerSPKISHA256 != broker.ServerSPKISHA256 {
		return dborderowner.ErrDenied
	}
	audit, err := dbordereffect.NewOpenBaoBindingAuditEnrollment(issuer, file, credential)
	if err != nil {
		return err
	}
	bao.ConfirmAuditEnrollment = audit.Confirm
	return nil
}

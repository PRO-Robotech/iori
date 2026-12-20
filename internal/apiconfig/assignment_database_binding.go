// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// Limit how long one Environment occupies the installation's shared owner
// slot. An external factory and the native identity observation can shorten it.
const assignmentDatabaseOwnerLease = 30 * time.Second

func validateAssignmentDatabaseEnrollment(confirmed dborderbridge.ConfirmedScopeEnrollment, scope dborderowner.Scope,
	registry dborderbridge.InstallationRegistry,
) error {
	binding, pair := confirmed.Binding, confirmed.Enrollment
	writer, reader, err := dborderowner.ScopeProviderLoginNames(scope, pair.Generation)
	_, targetsDigest, validTargets := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: registry.Workload.TargetID}})
	if err != nil || confirmed.Approval.Generation == 0 || confirmed.Approval.Standby == "" ||
		binding.Scope != scope || pair.Scope != scope || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Writer.OID == 0 || pair.Reader.OID == 0 || pair.Writer.OID == pair.Reader.OID ||
		scope.InstallationID != registry.InstallationID || scope.Address.AccountID == registry.HomeAccountID ||
		binding.ControllerID == "" || binding.ControllerID != registry.ControllerID ||
		binding.HomeAccountID == "" || binding.HomeAccountID != registry.HomeAccountID ||
		binding.ClusterID == "" || binding.ClusterID != registry.ClusterID ||
		binding.VaultAudience == "" || binding.VaultAudience != registry.VaultAudience ||
		!ids.IsValid(binding.ServiceAccountID, "sva") || !ids.IsValid(binding.ClientID, "soc") ||
		binding.Generation <= 0 || binding.Revision <= 0 || !workloaddelivery.ValidMaterialDigest(binding.SpecDigest) ||
		!validTargets || binding.TargetsDigest != targetsDigest {
		return dborderowner.ErrDenied
	}
	if !time.Now().Before(binding.ExpiresAt) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (p *loadedWorkloadPlanPreparation) assignmentDatabasePrimaryVault() (vaultkv.Endpoint, error) {
	var empty vaultkv.Endpoint
	if p == nil || p.database == nil || len(p.material.DatabaseMounts) != 1 {
		return empty, dborderowner.ErrUnavailable
	}
	primary, mounts := p.material.Vault, p.material.DatabaseMounts
	if primary.Namespace != "" || primary.AuthMode != vaultkv.AuthProtectedOAuth || primary.Validate() != nil ||
		!workloaddelivery.ValidDatabaseMounts(primary, mounts) {
		return empty, dborderowner.ErrDenied
	}
	primary.KVMount = mounts[0]
	return primary, nil
}

func (p *loadedWorkloadPlanPreparation) assignmentDatabaseVault(scope dborderowner.Scope) (vaultkv.Endpoint, error) {
	physical, err := p.assignmentDatabasePrimaryVault()
	if err != nil {
		return vaultkv.Endpoint{}, err
	}
	a := scope.Address
	physical.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	if physical.Namespace == "" || physical.Validate() != nil {
		return vaultkv.Endpoint{}, dborderowner.ErrDenied
	}
	return physical, nil
}

// Restrict the independent signer to candidates from the leased assignment.
// The coordinator supplies the candidate from its bound target and the
// registry independently verifies the resulting proof before persisting it.
type assignmentDatabaseOrderAdmission struct {
	binding   dborderbridge.InstallationScopeBinding
	lifetime  context.Context
	expires   time.Time
	authority dborderbridge.AdmissionAuthority
}

func (a assignmentDatabaseOrderAdmission) Admit(ctx context.Context, order dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
	var empty dborderowner.Admission
	b := a.binding
	if order.Key.Scope != b.Scope || order.ControllerSubjectID != "service_account:"+b.ControllerID ||
		order.AssignmentGeneration != b.Generation || order.SpecRevision != b.Revision ||
		order.SpecDigest != b.SpecDigest || order.ProtectedTargetsDigest != b.TargetsDigest ||
		order.Key.RequestID == "" || order.Class != spec.DatabaseClassPostgresSmall {
		return empty, nil, dborderowner.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil || a.lifetime.Err() != nil || !time.Now().Before(a.expires) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, a.expires)
	stop := context.AfterFunc(a.lifetime, cancel)
	defer stop()
	defer cancel()
	admission, proof, err := a.authority.Admit(ctx, order)
	if err != nil {
		return empty, nil, err
	}
	if ctx.Err() != nil || a.lifetime.Err() != nil || !order.MatchesAdmission(admission) || len(proof) == 0 {
		return empty, nil, dborderowner.ErrUnavailable
	}
	return admission, proof, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InstallationRegistry binds one installation controller to the ordinary
// workload profile. The inventory supplies only a candidate address. Each
// mutation requires a fresh private API read and a registry WAL confirmation.
type InstallationRegistry struct {
	InstallationID string
	ControllerID   string
	HomeAccountID  string
	ClusterID      string
	VaultAudience  string
	Workload       InstallationWorkloadTarget
	Targets        TargetReader
}

// No credential or raw proof is persisted. The registry stores a digest of
// exactly the authenticated target and the allocated native role pair.
type installationRegistryBinding struct {
	Scope                                                dborderowner.Scope
	ControllerID, HomeAccountID                          string
	ClusterID, VaultAudience, ServiceAccountID, ClientID string
	Generation, Revision                                 int64
	SpecDigest, TargetsDigest                            string
	ExpiresAt                                            time.Time
}

// ReadTarget returns the live canonical target and its confirmed federation
// binding only for this installation's enrolled ordinary workload profile.
func (r InstallationRegistry) ReadTarget(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
	if r.InstallationID != scope.InstallationID || r.HomeAccountID == "" || !jwsv1.ValidID(r.ClusterID) || r.VaultAudience == "" {
		return nil, dborderowner.ErrInvalid
	}
	t, err := bindOrderTarget(r.Targets, scope, r.ControllerID, r.HomeAccountID, r.Workload)
	if err != nil {
		return nil, err
	}
	target, err := t.read(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := projectTarget(target, scope, "service_account:"+r.ControllerID, t.installation); err != nil {
		return nil, err
	}
	identity := target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	if identity == nil || len(identity.ProtoReflect().GetUnknown()) != 0 ||
		identity.GetClusterId() != r.ClusterID || identity.GetAudience() != r.VaultAudience ||
		!ids.IsValid(identity.GetServiceAccountId(), "sva") || !ids.IsValid(identity.GetClientId(), "soc") ||
		expiry == nil || len(expiry.ProtoReflect().GetUnknown()) != 0 || expiry.CheckValid() != nil || !time.Now().Before(expiry.AsTime()) {
		return nil, dborderowner.ErrDenied
	}
	return target, nil
}

func (r InstallationRegistry) observe(ctx context.Context, scope dborderowner.Scope) (installationRegistryBinding, error) {
	target, err := r.ReadTarget(ctx, scope)
	if err != nil {
		return installationRegistryBinding{}, err
	}
	identity := target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	return installationRegistryBinding{
		Scope: scope, ControllerID: r.ControllerID, HomeAccountID: r.HomeAccountID,
		ClusterID: r.ClusterID, VaultAudience: r.VaultAudience,
		ServiceAccountID: identity.GetServiceAccountId(), ClientID: identity.GetClientId(),
		Generation: target.GetTarget().GetGeneration(), Revision: target.GetCurrent().GetRevision(),
		SpecDigest: target.GetCurrent().GetSpecDigest(), TargetsDigest: target.GetProtectedTargetsDigest(), ExpiresAt: expiry.AsTime(),
	}, nil
}

func (b installationRegistryBinding) evidence(pair dborderowner.ScopeEnrollment) ([]byte, error) {
	writer, reader, err := dborderowner.ScopeProviderLoginNames(b.Scope, pair.Generation)
	if err != nil || pair.Scope != b.Scope || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Reader.OID == 0 || pair.Writer.OID == 0 || pair.Writer.OID == pair.Reader.OID {
		return nil, dborderowner.ErrDenied
	}
	return json.Marshal(struct {
		Domain  string
		Binding installationRegistryBinding
		Pair    dborderowner.ScopeEnrollment
	}{"iori/database-order/installation-registration/v1", b, pair})
}

type confirmAllocatedPair func(context.Context, dborderowner.ScopeEnrollment) (bool, error)

func (r InstallationRegistry) verifiers(binding installationRegistryBinding, confirm confirmAllocatedPair) dborderowner.ScopeEnrollmentVerifiers {
	return dborderowner.ScopeEnrollmentVerifiers{
		ConfirmEnvironment: func(ctx context.Context, scope dborderowner.Scope) (time.Time, error) {
			if binding.Scope != scope {
				return time.Time{}, nil
			}
			current, err := r.observe(ctx, scope)
			if errors.Is(err, dborderowner.ErrDenied) {
				return time.Time{}, nil
			}
			if err != nil || current != binding {
				return time.Time{}, err
			}
			return current.ExpiresAt, nil
		},
		Enroll: func(ctx context.Context, pair dborderowner.ScopeEnrollment, proof []byte) (dborderowner.ProofVerification, error) {
			var denied dborderowner.ProofVerification
			expected, err := binding.evidence(pair)
			if err != nil || !bytes.Equal(proof, expected) || confirm == nil {
				return denied, nil
			}
			ok, err := confirm(ctx, pair)
			if err != nil || !ok || ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
				return denied, err
			}
			// ScopeRegistrar always calls ConfirmEnvironment again after
			// this independent ledger check and before the SQL mutation.
			return dborderowner.ProofVerification{ValidUntil: binding.ExpiresAt}, nil
		},
		// Absence from a listing does not prove retirement or drain.
		Retire: func(context.Context, dborderowner.ScopeEnrollment, []byte) (dborderowner.ProofVerification, error) {
			return dborderowner.ProofVerification{}, nil
		},
	}
}

// Reconcile prepares the registration for an assigned Environment. It cannot
// authorize a Database order, grant access to a workload or retire an owner.
func (r InstallationRegistry) Reconcile(ctx context.Context, address store.Address, config *pgxpool.Config, wal store.WALAuthority) error {
	scope := dborderowner.Scope{InstallationID: r.InstallationID, Address: address}
	binding, err := r.observe(ctx, scope)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, binding.ExpiresAt)
	defer cancel()
	var registrar *dborderowner.ScopeRegistrar
	verifiers := r.verifiers(binding, func(ctx context.Context, pair dborderowner.ScopeEnrollment) (bool, error) {
		return registrar.ConfirmAllocated(ctx, pair)
	})
	registrar, err = dborderowner.OpenScopeRegistrar(ctx, config, r.InstallationID, wal, verifiers)
	if err != nil {
		return err
	}
	defer registrar.Close()
	pair, err := registrar.Allocate(ctx, scope)
	if err != nil {
		return err
	}
	proof, err := binding.evidence(pair)
	if err != nil {
		return err
	}
	return registrar.Enroll(ctx, pair, proof)
}

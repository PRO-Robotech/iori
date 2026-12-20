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

// InstallationScopeBinding identifies the authenticated assignment and native
// workload federation observation used to enroll an Environment. ExpiresAt
// bounds the freshness of that observation.
type InstallationScopeBinding struct {
	Scope                                                dborderowner.Scope
	ControllerID, HomeAccountID                          string
	ClusterID, VaultAudience, ServiceAccountID, ClientID string
	Generation, Revision                                 int64
	SpecDigest, TargetsDigest                            string
	ExpiresAt                                            time.Time
}

// ConfirmedScopeEnrollment binds the WAL-confirmed native SQL pair to the
// exact live assignment and workload federation identity used to enroll it.
type ConfirmedScopeEnrollment struct {
	Approval   store.WALApproval
	Enrollment dborderowner.ScopeEnrollment
	Binding    InstallationScopeBinding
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
	if err := validateInstallationWorkloadIdentity(target, r.ClusterID, r.VaultAudience); err != nil {
		return nil, err
	}
	return target, nil
}

func validateInstallationWorkloadIdentity(target *ioriv1.ControllerTarget, cluster, audience string) error {
	identity := target.GetLiveWorkloadIdentity()
	expiry := identity.GetExpiresAt()
	if identity == nil || len(identity.ProtoReflect().GetUnknown()) != 0 ||
		identity.GetClusterId() != cluster || identity.GetAudience() != audience ||
		!ids.IsValid(identity.GetServiceAccountId(), "sva") || !ids.IsValid(identity.GetClientId(), "soc") ||
		expiry == nil || len(expiry.ProtoReflect().GetUnknown()) != 0 || expiry.CheckValid() != nil || !time.Now().Before(expiry.AsTime()) {
		return dborderowner.ErrDenied
	}
	return nil
}

func (r InstallationRegistry) observe(ctx context.Context, scope dborderowner.Scope) (InstallationScopeBinding, error) {
	target, err := r.ReadTarget(ctx, scope)
	if err != nil {
		return InstallationScopeBinding{}, err
	}
	return r.binding(scope, target), nil
}

func (r InstallationRegistry) binding(scope dborderowner.Scope, target *ioriv1.ControllerTarget) InstallationScopeBinding {
	identity := target.GetLiveWorkloadIdentity()
	return InstallationScopeBinding{
		Scope: scope, ControllerID: r.ControllerID, HomeAccountID: r.HomeAccountID,
		ClusterID: r.ClusterID, VaultAudience: r.VaultAudience,
		ServiceAccountID: identity.GetServiceAccountId(), ClientID: identity.GetClientId(),
		Generation: target.GetTarget().GetGeneration(), Revision: target.GetCurrent().GetRevision(),
		SpecDigest: target.GetCurrent().GetSpecDigest(), TargetsDigest: target.GetProtectedTargetsDigest(), ExpiresAt: identity.GetExpiresAt().AsTime(),
	}
}

// ReadBoundTarget checks that a live target still covers the original owner
// lease. A renewed observation can cover that lease without extending it.
func (r InstallationRegistry) ReadBoundTarget(ctx context.Context, binding InstallationScopeBinding) (*ioriv1.ControllerTarget, error) {
	target, err := r.ReadTarget(ctx, binding.Scope)
	if err != nil {
		return nil, err
	}
	if !binding.CoversLease(r.binding(binding.Scope, target)) {
		return nil, dborderowner.ErrDenied
	}
	return target, nil
}

// CoversLease requires the same assignment, protected targets and workload
// federation through the original expiry. A refresh cannot extend this lease.
func (b InstallationScopeBinding) CoversLease(current InstallationScopeBinding) bool {
	if !time.Now().Before(b.ExpiresAt) || current.ExpiresAt.Before(b.ExpiresAt) {
		return false
	}
	current.ExpiresAt = b.ExpiresAt
	return current == b
}

func (b InstallationScopeBinding) evidence(pair dborderowner.ScopeEnrollment) ([]byte, error) {
	writer, reader, err := dborderowner.ScopeProviderLoginNames(b.Scope, pair.Generation)
	if err != nil || pair.Scope != b.Scope || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Reader.OID == 0 || pair.Writer.OID == 0 || pair.Writer.OID == pair.Reader.OID {
		return nil, dborderowner.ErrDenied
	}
	return json.Marshal(struct {
		Domain  string
		Binding InstallationScopeBinding
		Pair    dborderowner.ScopeEnrollment
	}{"iori/database-order/installation-registration/v1", b, pair})
}

type confirmAllocatedPair func(context.Context, dborderowner.ScopeEnrollment) (bool, error)

func (r InstallationRegistry) verifiers(binding InstallationScopeBinding, confirm confirmAllocatedPair) dborderowner.ScopeEnrollmentVerifiers {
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
	_, err := r.ReconcileEnrollment(ctx, address, config, wal)
	return err
}

// ReconcileEnrollment returns the original observation and the exact enrolled
// SQL pair after a separate, current readback of the pair and target. The
// caller's context bounds registration. Binding.ExpiresAt bounds the result.
func (r InstallationRegistry) ReconcileEnrollment(ctx context.Context, address store.Address, config *pgxpool.Config,
	wal store.WALAuthority,
) (ConfirmedScopeEnrollment, error) {
	scope := dborderowner.Scope{InstallationID: r.InstallationID, Address: address}
	binding, err := r.observe(ctx, scope)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, binding.ExpiresAt)
	defer cancel()
	registrar, err := r.openRegistrar(ctx, binding, config, wal)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	defer registrar.Close()
	return r.enrollScope(ctx, binding, registrar)
}

// ConfirmEnrollment checks the current target, the native logins and the WAL
// enrollment of a running session. It never allocates a replacement pair.
func (r InstallationRegistry) ConfirmEnrollment(ctx context.Context, enrollment ConfirmedScopeEnrollment,
	config *pgxpool.Config, wal store.WALAuthority,
) error {
	return r.withEnrollmentReadback(ctx, enrollment, config, wal,
		func(ctx context.Context, registrar *dborderowner.ScopeRegistrar, proof []byte) error {
			approval, err := registrar.ConfirmEnrolled(ctx, enrollment.Enrollment, proof)
			if err != nil {
				return err
			}
			if approval.Generation == 0 || approval != enrollment.Approval {
				return dborderowner.ErrUnavailable
			}
			return nil
		})
}

// ConfirmOpenBaoEnrollmentGeneration returns the provider-assigned UUID of the
// exact live pair after independent WAL confirmation and a fresh target check.
func (r InstallationRegistry) ConfirmOpenBaoEnrollmentGeneration(ctx context.Context, enrollment ConfirmedScopeEnrollment,
	config *pgxpool.Config, wal store.WALAuthority,
) (string, error) {
	var generation string
	err := r.withEnrollmentReadback(ctx, enrollment, config, wal,
		func(ctx context.Context, registrar *dborderowner.ScopeRegistrar, proof []byte) error {
			var err error
			generation, err = registrar.ConfirmOpenBaoEnrollmentGeneration(ctx, enrollment.Enrollment, proof, enrollment.Approval)
			if err != nil {
				return err
			}
			_, err = r.ReadBoundTarget(ctx, enrollment.Binding)
			return err
		})
	if err != nil {
		return "", err
	}
	return generation, nil
}

func (r InstallationRegistry) withEnrollmentReadback(ctx context.Context, enrollment ConfirmedScopeEnrollment,
	config *pgxpool.Config, wal store.WALAuthority, read func(context.Context, *dborderowner.ScopeRegistrar, []byte) error,
) error {
	binding, err := r.observe(ctx, enrollment.Binding.Scope)
	if err != nil {
		return err
	}
	if !enrollment.Binding.CoversLease(binding) {
		return dborderowner.ErrDenied
	}
	proof, err := binding.evidence(enrollment.Enrollment)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, enrollment.Binding.ExpiresAt)
	defer cancel()
	registrar, err := r.openRegistrar(ctx, binding, config, wal)
	if err != nil {
		return err
	}
	defer registrar.Close()
	return read(ctx, registrar, proof)
}

func (r InstallationRegistry) openRegistrar(ctx context.Context, binding InstallationScopeBinding, config *pgxpool.Config,
	wal store.WALAuthority,
) (*dborderowner.ScopeRegistrar, error) {
	var registrar *dborderowner.ScopeRegistrar
	verifiers := r.verifiers(binding, func(ctx context.Context, pair dborderowner.ScopeEnrollment) (bool, error) {
		return registrar.ConfirmAllocated(ctx, pair)
	})
	var err error
	registrar, err = dborderowner.OpenScopeRegistrar(ctx, config, r.InstallationID, wal, verifiers)
	return registrar, err
}

type installationScopeRegistrar interface {
	Allocate(context.Context, dborderowner.Scope) (dborderowner.ScopeEnrollment, error)
	Enroll(context.Context, dborderowner.ScopeEnrollment, []byte) error
	ConfirmEnrolled(context.Context, dborderowner.ScopeEnrollment, []byte) (store.WALApproval, error)
}

func (r InstallationRegistry) enrollScope(ctx context.Context, binding InstallationScopeBinding, registrar installationScopeRegistrar,
) (ConfirmedScopeEnrollment, error) {
	pair, err := registrar.Allocate(ctx, binding.Scope)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	proof, err := binding.evidence(pair)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	if err := registrar.Enroll(ctx, pair, proof); err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	approval, err := registrar.ConfirmEnrolled(ctx, pair, proof)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	current, err := r.observe(ctx, binding.Scope)
	if err != nil {
		return ConfirmedScopeEnrollment{}, err
	}
	if current != binding {
		return ConfirmedScopeEnrollment{}, dborderowner.ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
		return ConfirmedScopeEnrollment{}, dborderowner.ErrUnavailable
	}
	if approval.Generation == 0 || approval.Standby == "" {
		return ConfirmedScopeEnrollment{}, dborderowner.ErrUnavailable
	}
	return ConfirmedScopeEnrollment{Enrollment: pair, Binding: binding, Approval: approval}, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const scopeRegistrarLogin = "iori_db_order_scope_registrar"

var scopeLoginPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ScopeLogin identifies an existing CNPG login on the registry primary.
type ScopeLogin struct {
	Name string
	OID  uint32
}

// ScopeEnrollment identifies an immutable pair of distinct logins for one
// Environment. The first pair has generation 1. Each replacement advances it.
type ScopeEnrollment struct {
	Scope      Scope
	Generation int64
	Writer     ScopeLogin
	Reader     ScopeLogin
}

func (e ScopeEnrollment) valid() bool {
	return e.Scope.valid() && e.Generation > 0 && e.Writer.OID != 0 && e.Reader.OID != 0 && e.Writer.OID != e.Reader.OID &&
		e.Writer.Name != e.Reader.Name && scopeLoginPattern.MatchString(e.Writer.Name) && scopeLoginPattern.MatchString(e.Reader.Name)
}

type VerifyScopeEnrollment func(context.Context, ScopeEnrollment, []byte) (ProofVerification, error)

type ScopeEnrollmentVerifiers struct {
	// ConfirmEnvironment reads the current canonical Kaname parent chain and
	// the WAL-confirmed local registration for the exact address. A zero
	// deadline without an error means that registration is not confirmed.
	ConfirmEnvironment func(context.Context, Scope) (time.Time, error)
	// Enroll correlates evidence with both native certificate-only CNPG logins
	// and this exact scope and generation.
	Enroll VerifyScopeEnrollment
	// Retire verifies authorization for this exact pair's retirement and
	// checks the previous owner is fenced and all its admitted effects drained.
	Retire VerifyScopeEnrollment
}

// ScopeRegistrar records authorized login pairs in the external order
// registry. The native provider provisions the logins, TLS and scoped workers.
type ScopeRegistrar struct {
	registry       *Store
	installationID string
	verifiers      ScopeEnrollmentVerifiers
}

// OpenScopeRegistrar requires the separate certificate-authenticated SQL role
// and the registry's independent WAL authority.
func OpenScopeRegistrar(ctx context.Context, configuration *pgxpool.Config, installationID string, wal store.WALAuthority,
	verifiers ScopeEnrollmentVerifiers,
) (*ScopeRegistrar, error) {
	if ctx == nil || configuration == nil || configuration.ConnConfig == nil || configuration.ConnConfig.Password != "" || !jwsv1.ValidID(installationID) ||
		verifiers.ConfirmEnvironment == nil || verifiers.Enroll == nil || verifiers.Retire == nil {
		return nil, ErrInvalid
	}
	registry, err := openRegistry(ctx, configuration, Config{}, wal, checkScopeRegistrarRole)
	if err != nil {
		return nil, err
	}
	return &ScopeRegistrar{registry: registry, installationID: installationID, verifiers: verifiers}, nil
}

func checkScopeRegistrarRole(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT session_user = $1 AND current_user = session_user
		AND (pg_catalog.inet_client_addr() IS NULL OR EXISTS (SELECT FROM pg_catalog.pg_stat_ssl AS connection
			WHERE connection.pid = pg_catalog.pg_backend_pid() AND connection.ssl AND connection.client_dn IS NOT NULL))
		AND EXISTS (SELECT FROM pg_catalog.pg_roles AS role WHERE role.rolname = session_user AND role.rolcanlogin
			AND NOT (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS membership WHERE membership.member = role.oid)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_database AS db WHERE db.datname = current_database() AND db.datdba = role.oid))
		AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE, TEMPORARY')
		AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace AS ns WHERE ns.nspname !~ '^pg_'
			AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'CREATE'))
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user,
			'iori_db_order.change_scope_enrollment(boolean,text,text,text,text,text,bigint,oid,text,oid,text,text)', 'EXECUTE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
			WHERE ns.nspname !~ '^pg_' AND ns.nspname <> 'information_schema' AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
			AND pg_catalog.has_schema_privilege(session_user, ns.oid, 'USAGE')
			AND (pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
				OR pg_catalog.has_table_privilege(session_user, rel.oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')))`
	var allowed bool
	if err := conn.QueryRow(ctx, query, scopeRegistrarLogin).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}

func (r *ScopeRegistrar) Close() { r.registry.Close() }

// Enroll records both logins together after current authorization. Replaying
// the latest live pair confirms the same WAL record without changing it.
func (r *ScopeRegistrar) Enroll(ctx context.Context, enrollment ScopeEnrollment, proof []byte) error {
	return r.change(ctx, enrollment, proof, false, r.verifyEnrollment)
}

// ConfirmEnrolled replays the exact enrollment check in a read-only
// transaction. An active pair returns success without a write. PostgreSQL
// rejects any attempt to insert a missing enrollment. Read Committed lets
// the function observe changes committed before it acquires the lifecycle lock.
func (r *ScopeRegistrar) ConfirmEnrolled(ctx context.Context, enrollment ScopeEnrollment, proof []byte) (store.WALApproval, error) {
	return r.confirmEnrolled(ctx, enrollment, proof, nil)
}

func (r *ScopeRegistrar) confirmEnrolled(ctx context.Context, enrollment ScopeEnrollment, proof []byte,
	read func(context.Context, pgx.Tx, store.WALApproval) error,
) (store.WALApproval, error) {
	fingerprint, deadline, err := r.scopeEnrollmentEvidence(ctx, enrollment, proof, r.verifyEnrollment)
	if err != nil {
		return store.WALApproval{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var outcome error
	var approval store.WALApproval
	err = store.WithWALApproval(ctx, r.registry.pool, r.registry.wal, pgx.ReadCommitted, pgx.ReadOnly,
		func(tx pgx.Tx, opened store.WALApproval) (bool, error) {
			outcome = changeScopeEnrollment(ctx, tx, enrollment, false, fingerprint)
			if outcome == nil && read != nil {
				outcome = read(ctx, tx, opened)
			}
			if confirmRegistryOutcome(outcome) {
				approval = opened
				return true, nil
			}
			return false, outcome
		})
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return store.WALApproval{}, ErrUnavailable
	}
	if outcome != nil {
		return store.WALApproval{}, outcome
	}
	return approval, nil
}

func (r *ScopeRegistrar) verifyEnrollment(ctx context.Context, enrollment ScopeEnrollment, proof []byte) (ProofVerification, error) {
	verified, err := r.verifiers.Enroll(ctx, enrollment, proof)
	if err != nil || verified.ValidUntil.IsZero() {
		return ProofVerification{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, verified.ValidUntil)
	defer cancel()
	registeredUntil, err := r.verifiers.ConfirmEnvironment(ctx, enrollment.Scope)
	if err != nil || ctx.Err() != nil {
		return ProofVerification{}, ErrUnavailable
	}
	if registeredUntil.Before(verified.ValidUntil) {
		verified.ValidUntil = registeredUntil
	}
	return verified, nil
}

// Retire closes access by this pair after verified fencing and session drain.
// The provider disables its own native logins. The scoped orders and effects
// are retained.
func (r *ScopeRegistrar) Retire(ctx context.Context, enrollment ScopeEnrollment, proof []byte) error {
	return r.change(ctx, enrollment, proof, true, r.verifiers.Retire)
}

func (r *ScopeRegistrar) change(ctx context.Context, enrollment ScopeEnrollment, proof []byte, retire bool, verify VerifyScopeEnrollment) error {
	fingerprint, deadline, err := r.scopeEnrollmentEvidence(ctx, enrollment, proof, verify)
	if err != nil {
		return err
	}
	if retire && scopeProviderLoginPattern.MatchString(enrollment.Writer.Name) &&
		scopeProviderLoginPattern.MatchString(enrollment.Reader.Name) {
		if err := r.fenceAllocated(ctx, enrollment, deadline); err != nil {
			return err
		}
	}
	_, err = transactWithProof(ctx, r.registry, deadline, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		return struct{}{}, changeScopeEnrollment(ctx, tx, enrollment, retire, fingerprint)
	})
	return err
}

func (r *ScopeRegistrar) scopeEnrollmentEvidence(ctx context.Context, enrollment ScopeEnrollment, proof []byte,
	verify VerifyScopeEnrollment,
) (string, time.Time, error) {
	if ctx == nil || !enrollment.valid() {
		return "", time.Time{}, ErrInvalid
	}
	if enrollment.Scope.InstallationID != r.installationID {
		return "", time.Time{}, ErrDenied
	}
	return verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return verify(ctx, enrollment, evidence)
	})
}

func changeScopeEnrollment(ctx context.Context, tx pgx.Tx, enrollment ScopeEnrollment, retire bool, fingerprint string) error {
	const query = `SELECT iori_db_order.change_scope_enrollment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	args := append([]any{retire}, scopeProviderPairArgs(enrollment)...)
	args = append(args, fingerprint)
	var outcome string
	if err := tx.QueryRow(ctx, query, args...).Scan(&outcome); err != nil {
		return ErrUnavailable
	}
	switch outcome {
	case "ok":
		return nil
	case "denied":
		return ErrDenied
	case "conflict":
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

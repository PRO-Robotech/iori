// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var leaseLoginName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// OpenBaoBindingRetirementHold covers the full maximum signing window,
// measured locally on a monotonic clock after WAL-confirmed drain.
const OpenBaoBindingRetirementHold = maxOpenBaoBindingFenceLease

type OpenBaoBindingLeaseSigner struct {
	registry *Store
	key      ed25519.PrivateKey
}

// OpenOpenBaoBindingLeaseSigner connects as a signer-only SQL login. The
// installation authority activates immutable enrollments with a different
// login. A signature requires a reservation confirmed by the independent WAL
// authority on the serving database generation.
func OpenOpenBaoBindingLeaseSigner(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority, seed []byte) (*OpenBaoBindingLeaseSigner, error) {
	if len(seed) != ed25519.SeedSize || ([ed25519.SeedSize]byte)(seed) == ([ed25519.SeedSize]byte{}) {
		return nil, ErrInvalid
	}
	registry, err := openRegistry(ctx, config, Config{}, wal, func(ctx context.Context, conn *pgx.Conn) error {
		return checkLeaseLogin(ctx, conn, false)
	})
	if err != nil {
		return nil, err
	}
	return &OpenBaoBindingLeaseSigner{registry: registry, key: ed25519.NewKeyFromSeed(seed)}, nil
}

func (s *OpenBaoBindingLeaseSigner) Close() { s.registry.Close() }

func (s *OpenBaoBindingLeaseSigner) ConfirmReadiness(ctx context.Context) error {
	_, err := transact(ctx, s.registry, pgx.ReadOnly, func(tx pgx.Tx) (struct{}, error) {
		return struct{}{}, checkLeaseLogin(ctx, tx.Conn(), false)
	})
	return err
}

func (s *OpenBaoBindingLeaseSigner) Sign(ctx context.Context, request OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error) {
	var none OpenBaoBindingSignedFenceLease
	binding, err := leaseBinding(request)
	if err != nil || request.Challenge == ([sha256.Size]byte{}) {
		return none, ErrInvalid
	}

	lease, err := transact(ctx, s.registry, pgx.ReadWrite, func(tx pgx.Tx) (OpenBaoBindingFenceLease, error) {
		result := OpenBaoBindingFenceLease{Request: request}
		var expiry *time.Time
		if !request.Enrollment.PolicyExpiresAt.IsZero() {
			expiry = &request.Enrollment.PolicyExpiresAt
		}
		const query = `SELECT issued_at, valid_until FROM iori_openbao_lease.reserve($1::text::uuid, $2, $3, $4)`
		err := tx.QueryRow(ctx, query, request.Generation, binding.enrollment[:],
			int32(maxOpenBaoBindingFenceLease/time.Second), expiry).Scan(&result.IssuedAt, &result.ValidUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return result, ErrDenied
		}
		return result, err
	})
	if err != nil {
		return none, err
	}
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	if ctx.Err() != nil || !time.Now().Before(lease.ValidUntil) || !lease.IssuedAt.Before(lease.ValidUntil) ||
		lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) ||
		(!request.Enrollment.PolicyExpiresAt.IsZero() && lease.ValidUntil.After(request.Enrollment.PolicyExpiresAt)) {
		return none, ErrUnavailable
	}
	body, err := OpenBaoBindingFenceLeaseProofBody(lease)
	if err != nil {
		return none, err
	}
	return OpenBaoBindingSignedFenceLease{Lease: lease, Signature: ed25519.Sign(s.key, body)}, nil
}

type OpenBaoBindingLeaseManager struct {
	registry        *Store
	publicationOnly bool
}

// OpenOpenBaoBindingLeaseManager is for installation-time configuration changes.
// Provider credentials must permit changes only through the installation
// authority implementing the activation and retirement protocol.
func OpenOpenBaoBindingLeaseManager(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*OpenBaoBindingLeaseManager, error) {
	registry, err := openRegistry(ctx, config, Config{}, wal, func(ctx context.Context, conn *pgx.Conn) error {
		return checkLeaseLogin(ctx, conn, true)
	})
	if err != nil {
		return nil, err
	}
	return &OpenBaoBindingLeaseManager{registry: registry}, nil
}

func (m *OpenBaoBindingLeaseManager) Close() { m.registry.Close() }

// Activate seals the provider enrollments after the installer configures and
// verifies them. The same generation can only be replayed with the same data.
func (m *OpenBaoBindingLeaseManager) Activate(ctx context.Context, generation, signer string, requests []OpenBaoBindingFenceRequest) error {
	if !jwsv1.ValidJTI(generation) || !leaseLoginName.MatchString(signer) || len(requests) == 0 || len(requests) > 128 {
		return ErrInvalid
	}
	enrollments := make([][]byte, 0, len(requests))
	roles := make([][]byte, 0, len(requests))
	policies := make([][]byte, 0, len(requests))
	for _, request := range requests {
		binding, err := leaseBinding(request)
		if err != nil || request.Generation != generation || request.Challenge != ([sha256.Size]byte{}) {
			return ErrInvalid
		}
		enrollments = append(enrollments, binding.enrollment[:])
		roles = append(roles, binding.role[:])
		policies = append(policies, binding.policy[:])
	}
	activated, err := transact(ctx, m.registry, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var accepted bool
		err := tx.QueryRow(ctx, `SELECT iori_openbao_lease.activate($1::text::uuid, $2, $3, $4, $5)`, generation,
			signer, enrollments, roles, policies).Scan(&accepted)
		return accepted, err
	})
	if err != nil {
		return err
	}
	if !activated {
		return ErrDenied
	}
	return nil
}

// Drain stops new signatures and returns the deadline of existing leases.
func (m *OpenBaoBindingLeaseManager) Drain(ctx context.Context, generation string) (time.Time, error) {
	if !jwsv1.ValidJTI(generation) {
		return time.Time{}, ErrInvalid
	}
	return transact(ctx, m.registry, pgx.ReadWrite, func(tx pgx.Tx) (time.Time, error) {
		var deadline *time.Time
		if err := tx.QueryRow(ctx, `SELECT iori_openbao_lease.drain($1::text::uuid)`, generation).Scan(&deadline); err != nil {
			return time.Time{}, err
		}
		if deadline == nil {
			return time.Time{}, ErrDenied
		}
		return deadline.UTC(), nil
	})
}

// Retire confirms that the installer may remove the provider enrollment.
func (m *OpenBaoBindingLeaseManager) Retire(ctx context.Context, generation string) error {
	deadline, err := m.Drain(ctx, generation)
	if err != nil {
		return err
	}
	if time.Now().Before(deadline) {
		return ErrDenied
	}
	// PostgreSQL timestamps establish order and replay identity. A wall-clock
	// step on the database must not shorten the provider's drain interval.
	timer := time.NewTimer(OpenBaoBindingRetirementHold)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return ErrUnavailable
	}
	retired, err := transact(ctx, m.registry, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var ok bool
		err := tx.QueryRow(ctx, `SELECT iori_openbao_lease.retire($1::text::uuid)`, generation).Scan(&ok)
		return ok, err
	})
	if err != nil {
		return err
	}
	if !retired {
		return ErrDenied
	}
	return nil
}

type openBaoLeaseBinding struct {
	enrollment [sha256.Size]byte
	role       [sha256.Size]byte
	policy     [sha256.Size]byte
}

func leaseBinding(request OpenBaoBindingFenceRequest) (openBaoLeaseBinding, error) {
	var none openBaoLeaseBinding
	state := request.Enrollment
	entry := state.Enrollment
	read := entry.Read
	origin, err := ioriclient.NormalizeOrigin(read.Vault.Origin)
	path, underMount := strings.CutPrefix(read.Path, read.Vault.KVMount+"/subkeys/")
	prefix, source, hasPrefix := strings.Cut(path, "/")
	data := workloaddelivery.Reference{Path: read.Vault.KVMount + "/data/" + path, Version: read.Version}
	if !jwsv1.ValidJTI(request.Generation) || request.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!openBaoBindingIssuerName.MatchString(request.MountAccessor) || !read.Scope.valid() ||
		err != nil || origin != read.Vault.Origin || read.Vault.Validate() != nil || read.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!underMount || !hasPrefix || prefix == "" || !data.Valid() ||
		!openBaoBindingIssuerSource.MatchString(source[strings.LastIndex(source, "/")+1:]) ||
		read.Version != "1" || !openBaoBindingIssuerName.MatchString(entry.Role) || !openBaoBindingIssuerName.MatchString(entry.Policy) ||
		entry.Policy == "default" || entry.Policy == "root" || state.PolicyVersion < 0 ||
		state.TokenExplicitMaxTTL < time.Second || state.TokenExplicitMaxTTL > maxOpenBaoMetadataTokenTTL ||
		state.TokenExplicitMaxTTL%time.Second != 0 {
		return none, ErrInvalid
	}
	if request.NamespaceID != "" && !validOpenBaoEnrollment(read.Scope, read.Vault, true, databaseidentity.OpenBaoEnrollment{
		Generation: request.Generation, NamespaceID: request.NamespaceID, MountAccessor: request.MountAccessor,
	}) {
		return none, ErrInvalid
	}
	request.Challenge = [sha256.Size]byte{}
	request.Enrollment.PolicyExpiresAt = state.PolicyExpiresAt.UTC()
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > maxOpenBaoMetadataBody {
		return none, ErrInvalid
	}
	// Provider aliases must not let a new generation reuse a native name.
	return openBaoLeaseBinding{
		enrollment: sha256.Sum256(append([]byte("iori/database/openbao/enrollment/v1\x00"), encoded...)),
		role:       sha256.Sum256([]byte("iori/database/openbao/role/v1\x00" + entry.Role)),
		policy:     sha256.Sum256([]byte("iori/database/openbao/policy/v1\x00" + entry.Policy)),
	}, nil
}

func checkLeaseLogin(ctx context.Context, conn *pgx.Conn, manager bool) error {
	const query = `SELECT current_user = session_user
		AND pg_catalog.pg_has_role(session_user, (CASE WHEN $1::boolean THEN 'iori_openbao_lease_manager' ELSE 'iori_openbao_lease_signer' END)::name, 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, 'iori_openbao_lease', 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.reserve(uuid,bytea,integer,timestamptz)', 'EXECUTE') = (NOT $1)
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.activate(uuid,name,bytea[],bytea[],bytea[])', 'EXECUTE') = $1
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.drain(uuid)', 'EXECUTE') = $1
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.retire(uuid)', 'EXECUTE') = $1
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS r WHERE pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
			AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
				OR r.rolname IN ('pg_database_owner','pg_read_all_data','pg_write_all_data','pg_read_server_files','pg_write_server_files','pg_execute_server_program')
				OR r.rolname = CASE WHEN $1 THEN 'iori_openbao_lease_signer' ELSE 'iori_openbao_lease_manager' END
				OR pg_catalog.has_schema_privilege(r.oid, 'iori_openbao_lease', 'CREATE')
				OR pg_catalog.has_table_privilege(r.oid, 'iori_openbao_lease.generations', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
				OR pg_catalog.has_table_privilege(r.oid, 'iori_openbao_lease.bindings', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
				OR pg_catalog.has_any_column_privilege(r.oid, 'iori_openbao_lease.generations', 'SELECT, INSERT, UPDATE')
				OR pg_catalog.has_any_column_privilege(r.oid, 'iori_openbao_lease.bindings', 'SELECT, INSERT, UPDATE')))`
	var allowed bool
	if err := conn.QueryRow(ctx, query, manager).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}

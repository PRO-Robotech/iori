// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const scopeProviderDomain = "iori/database-order/scope-provider/v1"

var scopeProviderLoginPattern = regexp.MustCompile(`^iori_dbo_[wr]_[0-9a-f]{48}$`)

// ScopeProviderLoginNames derives the SQL login names for an Environment
// generation. HBA maps the iori_controller and iori_proxy certificate CNs
// to the writer and reader roles, respectively.
func ScopeProviderLoginNames(scope Scope, generation int64) (writer, reader string, err error) {
	if !scope.valid() || generation < 1 {
		return "", "", ErrInvalid
	}
	address := scope.Address
	content := strings.Join([]string{scopeProviderDomain, scope.InstallationID, address.AccountID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID, strconv.FormatInt(generation, 10)}, "\n")
	sum := sha256.Sum256([]byte(content))
	suffix := hex.EncodeToString(sum[:24])
	return "iori_dbo_w_" + suffix, "iori_dbo_r_" + suffix, nil
}

// Allocate creates or recovers an Environment's certificate-only pair after
// the canonical Environment authority and the independent registry WAL agree.
// Both roles start without any enrolled registry scope.
func (r *ScopeRegistrar) Allocate(ctx context.Context, scope Scope) (ScopeEnrollment, error) {
	if !scope.valid() {
		return ScopeEnrollment{}, ErrInvalid
	}
	if scope.InstallationID != r.installationID {
		return ScopeEnrollment{}, ErrDenied
	}
	if ctx.Err() != nil {
		return ScopeEnrollment{}, ErrUnavailable
	}
	deadline, err := r.verifiers.ConfirmEnvironment(ctx, scope)
	if err != nil || ctx.Err() != nil {
		return ScopeEnrollment{}, ErrUnavailable
	}
	if deadline.IsZero() {
		return ScopeEnrollment{}, ErrDenied
	}
	if !time.Now().Before(deadline) {
		return ScopeEnrollment{}, ErrUnavailable
	}
	const query = `SELECT outcome, generation, writer_oid, writer_name, reader_oid, reader_name
		FROM iori_db_order.allocate_scope_provider_pair($1,$2,$3,$4,$5)`
	return transactWithProof(ctx, r.registry, deadline, func(ctx context.Context, tx pgx.Tx) (ScopeEnrollment, error) {
		pair := ScopeEnrollment{Scope: scope}
		var outcome string
		err := tx.QueryRow(ctx, query, scopeArgs(scope)...).Scan(&outcome, &pair.Generation,
			&pair.Writer.OID, &pair.Writer.Name, &pair.Reader.OID, &pair.Reader.Name)
		if err != nil {
			return ScopeEnrollment{}, ErrUnavailable
		}
		if err := scopeProviderOutcome(outcome); err != nil {
			return ScopeEnrollment{}, err
		}
		writer, reader, err := ScopeProviderLoginNames(scope, pair.Generation)
		if err != nil || !pair.valid() || pair.Writer.Name != writer || pair.Reader.Name != reader {
			return ScopeEnrollment{}, ErrUnavailable
		}
		return pair, nil
	})
}

// ConfirmAllocated independently confirms the ledger and catalog identities
// of the exact live pair. It uses a read-only registry transaction with WAL
// confirmation and grants no authority to a scope or role supplied by callers.
func (r *ScopeRegistrar) ConfirmAllocated(ctx context.Context, pair ScopeEnrollment) (bool, error) {
	if !pair.valid() {
		return false, ErrInvalid
	}
	if pair.Scope.InstallationID != r.installationID {
		return false, ErrDenied
	}
	writer, reader, err := ScopeProviderLoginNames(pair.Scope, pair.Generation)
	if err != nil || writer != pair.Writer.Name || reader != pair.Reader.Name {
		return false, nil
	}
	const query = `SELECT iori_db_order.confirm_scope_provider_pair($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	return transact(ctx, r.registry, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var confirmed bool
		if err := tx.QueryRow(ctx, query, scopeProviderPairArgs(pair)...).Scan(&confirmed); err != nil {
			return false, ErrUnavailable
		}
		return confirmed, nil
	})
}

func (r *ScopeRegistrar) fenceAllocated(ctx context.Context, pair ScopeEnrollment, deadline time.Time) error {
	const query = `SELECT iori_db_order.fence_scope_provider_pair($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	_, err := transactWithProof(ctx, r.registry, deadline, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		var outcome string
		if err := tx.QueryRow(ctx, query, scopeProviderPairArgs(pair)...).Scan(&outcome); err != nil {
			return struct{}{}, ErrUnavailable
		}
		return struct{}{}, scopeProviderOutcome(outcome)
	})
	return err
}

func scopeProviderPairArgs(pair ScopeEnrollment) []any {
	return append(scopeArgs(pair.Scope), pair.Generation, pair.Writer.OID, pair.Writer.Name, pair.Reader.OID, pair.Reader.Name)
}

func scopeProviderOutcome(outcome string) error {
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

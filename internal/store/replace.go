package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type ReplaceRequest struct {
	Address                                                       Address
	ExpectedPlatforms                                             []string
	SubjectID, SubjectKind, ClientID, Key, OperationID, RequestID string
}

type Decision struct {
	ExpectedRevision int64
	Snapshot         *Snapshot
	RequestHash      []byte
	RuleVersion      int64
}

// Replace serializes new declarations per Environment. The callback compares an
// existing receipt or supplies the candidate and CAS base for a new receipt.
// It runs with the Environment locked and must do only local computation.
func (s *Store) Replace(ctx context.Context, request ReplaceRequest, decide func(current *Snapshot, receipt *Receipt) (Decision, error)) (*Receipt, error) {
	var receipt *Receipt
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const lock = `SELECT confirmed, required_platforms FROM iori.lock_environment($1, $2, $3, $4)`
		var confirmed bool
		var platforms []string
		err := tx.QueryRow(ctx, lock, request.Address.args()...).Scan(&confirmed, &platforms)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
			return false, ErrNotFound
		}
		if err != nil {
			return false, fmt.Errorf("lock environment: %w", err)
		}

		existing, err := findReceipt(ctx, tx, request.Address, request.SubjectID, request.Key)
		if err != nil {
			return false, err
		}
		current, err := readCurrent(ctx, tx, request.Address)
		if err != nil {
			return false, err
		}
		decision, err := decide(current, existing)
		if err != nil {
			return false, err
		}
		if existing != nil {
			if decision.Snapshot != nil || decision.ExpectedRevision != 0 || decision.RuleVersion != 0 || len(decision.RequestHash) != 0 {
				return false, errors.New("decision for an existing receipt must be empty")
			}
			receipt = existing
			return true, nil
		}

		if !slices.Equal(request.ExpectedPlatforms, platforms) {
			return false, ErrProfileChanged
		}

		receipt, err = save(ctx, tx, request, current, decision)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func save(ctx context.Context, tx pgx.Tx, request ReplaceRequest, current *Snapshot, decision Decision) (*Receipt, error) {
	var base int64
	if current != nil {
		base = current.Revision
	}
	if base != decision.ExpectedRevision {
		return nil, ErrRevisionConflict
	}
	if decision.Snapshot == nil || decision.RuleVersion <= 0 || decision.Snapshot.NormalizationVersion <= 0 {
		return nil, errors.New("new receipt requires a normalized declaration and comparison version")
	}

	var committedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT date_trunc('second', clock_timestamp())`).Scan(&committedAt); err != nil {
		return nil, fmt.Errorf("read database time: %w", err)
	}
	result, revision := ResultAlreadyCurrent, base
	if current == nil || current.Digest != decision.Snapshot.Digest {
		if base == math.MaxInt64 {
			return nil, errors.New("environment revision exhausted")
		}
		result, revision = ResultSaved, base+1
		if err := saveRevision(ctx, tx, request.Address, base, revision, committedAt, decision.Snapshot); err != nil {
			return nil, err
		}
	}

	const insertReceipt = `INSERT INTO iori.operation_receipts
		(account_id, project_id, application_id, environment_id, operation_id, idempotency_key,
		subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at, result, revision)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`
	_, err := tx.Exec(ctx, insertReceipt, append(request.Address.args(), request.OperationID, request.Key,
		request.SubjectID, request.SubjectKind, request.ClientID, ReplaceSpecRPC, PublicAudience,
		decision.RequestHash, decision.RuleVersion, committedAt, result, revision)...)
	if err != nil {
		return nil, fmt.Errorf("write operation receipt: %w", err)
	}

	const insertAudit = `INSERT INTO iori.audit_events
		(account_id, project_id, application_id, environment_id, operation_id, request_id)
		VALUES ($1, $2, $3, $4, $5, $6)`
	if _, err := tx.Exec(ctx, insertAudit, append(request.Address.args(), request.OperationID, request.RequestID)...); err != nil {
		return nil, fmt.Errorf("write operation audit: %w", err)
	}
	return &Receipt{
		ID: request.OperationID, Key: request.Key, SubjectID: request.SubjectID, SubjectKind: request.SubjectKind,
		ClientID: request.ClientID, Result: result, Address: request.Address, RequestHash: decision.RequestHash,
		RuleVersion: decision.RuleVersion, Revision: revision, CommittedAt: committedAt.UTC(),
	}, nil
}

func saveRevision(ctx context.Context, tx pgx.Tx, address Address, base, revision int64, createdAt time.Time, snapshot *Snapshot) error {
	const insertRevision = `INSERT INTO iori.spec_revisions
		(account_id, project_id, application_id, environment_id, revision, normalization_version, created_at, digest, spec, component_fingerprints)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := tx.Exec(ctx, insertRevision, append(address.args(), revision, snapshot.NormalizationVersion,
		createdAt, snapshot.Digest, snapshot.Spec, snapshot.ComponentFingerprints)...)
	if err != nil {
		return fmt.Errorf("write declaration revision: %w", err)
	}

	const advance = `INSERT INTO iori.spec_heads AS h (account_id, project_id, application_id, environment_id, revision)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (account_id, project_id, application_id, environment_id)
		DO UPDATE SET revision = EXCLUDED.revision WHERE h.revision = $6`
	tag, err := tx.Exec(ctx, advance, append(address.args(), revision, base)...)
	if err != nil {
		return fmt.Errorf("advance declaration pointer: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrRevisionConflict
	}
	return nil
}

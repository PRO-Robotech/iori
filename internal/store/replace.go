package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5"
)

var (
	ErrRouteRetirementLimit      = errors.New("environment route retirement limit reached")
	ErrManifestEvidenceExpired   = errors.New("manifest evidence missing or expired")
	ErrTrustedBuildTransition    = errors.New("trusted-build transition in progress")
	ErrDatabaseRequestsImmutable = errors.New("database requests cannot be removed or reassigned")
)

// RunKeyConflictError identifies the Job component whose key is retired or
// already bound to a different definition.
type RunKeyConflictError struct {
	ComponentID string
}

func (*RunKeyConflictError) Error() string { return "job run key conflict" }

const jobRunRulesVersion = 3
const databaseRequestRulesVersion = 4

type ReplaceRequest struct {
	Address                                                       Address
	ExpectedPlatforms                                             []string
	ExpectedTrustedBuild                                          TrustedBuildPolicy
	ExpectedTrustedBuildGeneration                                int64
	ExpectedTrustedBuildPolicyDigest                              string
	SubjectID, SubjectKind, ClientID, Key, OperationID, RequestID string
	OwnerAccountID                                                string
}

type Decision struct {
	ExpectedRevision        int64
	Snapshot                *Snapshot
	RequestHash             []byte
	RuleVersion             int64
	TrustedBuildUsableUntil time.Time
}

// Replace serializes new declarations per Environment. The callback compares an
// existing receipt or supplies the candidate and CAS base for a new receipt.
// It runs with the Environment locked and must do only local computation.
func (s *Store) Replace(ctx context.Context, request ReplaceRequest, decide func(current *Snapshot, receipt *Receipt) (Decision, error)) (*Receipt, error) {
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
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

		existing, err := findReceipt(ctx, tx, request.Address, request.SubjectID, request.Key, request.OwnerAccountID, ReplaceSpecRPC)
		if err != nil {
			return false, err
		}
		if existing == nil {
			// Read the policy in a new statement after acquiring the row lock.
			state, err := readTrustedBuildState(ctx, tx, request.Address)
			if err != nil {
				return false, err
			}
			if state.TransitionOpen {
				return false, ErrTrustedBuildTransition
			}
			if state.Policy != request.ExpectedTrustedBuild || state.Generation != request.ExpectedTrustedBuildGeneration ||
				state.Digest != request.ExpectedTrustedBuildPolicyDigest {
				return false, ErrProfileChanged
			}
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
			if decision.Snapshot != nil || decision.ExpectedRevision != 0 || decision.RuleVersion != 0 ||
				len(decision.RequestHash) != 0 || !decision.TrustedBuildUsableUntil.IsZero() {
				return false, errors.New("decision for an existing receipt must be empty")
			}
			receipt = existing
			return true, nil
		}

		if !slices.Equal(request.ExpectedPlatforms, platforms) {
			return false, ErrProfileChanged
		}
		if err := bindManifestEvidence(ctx, tx, request, decision.TrustedBuildUsableUntil); err != nil {
			return false, err
		}

		receipt, err = save(ctx, tx, request, current, decision)
		return true, err
	})
	if err != nil {
		if fault := pgfault.Classify(err); fault.Is(pgfault.Check) {
			switch fault.Constraint {
			case "trusted_build_transition_open":
				return nil, ErrTrustedBuildTransition
			case "trusted_build_policy_current":
				return nil, ErrProfileChanged
			case "trusted_build_evidence_current":
				return nil, ErrManifestEvidenceExpired
			}
		}
		return nil, err
	}
	return receipt, nil
}

func bindManifestEvidence(ctx context.Context, tx pgx.Tx, request ReplaceRequest, usableUntil time.Time) error {
	policy := request.ExpectedTrustedBuild
	databaseDeadline := ""
	if policy != (TrustedBuildPolicy{}) {
		var databaseNow time.Time
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&databaseNow); err != nil {
			return fmt.Errorf("sample manifest evidence clock: %w", err)
		}
		// Measure the local lifetime once the sample returns. An offset or a slow
		// round trip to the database cannot add usable time to the evidence.
		remaining := time.Until(usableUntil)
		if remaining <= 0 {
			return ErrManifestEvidenceExpired
		}
		databaseDeadline = databaseNow.Add(remaining).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	} else if !usableUntil.IsZero() {
		return ErrProfileChanged
	}
	if request.ExpectedTrustedBuildGeneration == 0 {
		return nil
	}
	const bind = `SELECT pg_catalog.set_config('iori.trusted_build_operation', $1, true),
		pg_catalog.set_config('iori.trusted_build_policy_id', $2, true),
		pg_catalog.set_config('iori.trusted_build_policy_revision', $3, true),
		pg_catalog.set_config('iori.trusted_build_generation', $4::bigint::text, true),
		pg_catalog.set_config('iori.trusted_build_usable_until', $5, true),
		pg_catalog.set_config('iori.trusted_build_policy_digest', $6, true)`
	if _, err := tx.Exec(ctx, bind, request.OperationID, policy.ID, policy.Revision, request.ExpectedTrustedBuildGeneration,
		databaseDeadline, request.ExpectedTrustedBuildPolicyDigest); err != nil {
		return fmt.Errorf("bind manifest evidence to receipt: %w", err)
	}
	return nil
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
	if decision.RuleVersion >= jobRunRulesVersion || decision.Snapshot.NormalizationVersion >= jobRunRulesVersion {
		// readCurrent has already pinned the head relation for this transaction.
		// Retain the migration requirement until this declaration or receipt commits.
		const query = `SELECT EXISTS (SELECT FROM pg_catalog.pg_trigger
			WHERE tgrelid = 'iori.spec_heads'::pg_catalog.regclass
				AND tgname = 'track_job_runs' AND tgenabled IN ('O', 'A')),
			(NOT $1::boolean OR EXISTS (SELECT FROM pg_catalog.pg_trigger
			WHERE tgrelid = 'iori.spec_heads'::pg_catalog.regclass
				AND tgname = 'guard_database_requests' AND tgenabled IN ('O', 'A')))`
		requiresDatabaseRequests := decision.RuleVersion >= databaseRequestRulesVersion || decision.Snapshot.NormalizationVersion >= databaseRequestRulesVersion
		var jobsInstalled, databaseRequestsInstalled bool
		if err := tx.QueryRow(ctx, query, requiresDatabaseRequests).Scan(&jobsInstalled, &databaseRequestsInstalled); err != nil {
			return nil, fmt.Errorf("check declaration migrations: %w", err)
		}
		if !jobsInstalled {
			return nil, errors.New("job run migration is required")
		}
		if !databaseRequestsInstalled {
			return nil, errors.New("database request migration is required")
		}
	}
	if base == 0 && initialJobComponent(decision.Snapshot) != "" {
		if err := checkInitialJobPlacement(ctx, tx, request.Address); err != nil {
			return nil, err
		}
	}

	committedAt, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return nil, err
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

	receipt := &Receipt{
		ID: request.OperationID, Key: request.Key, SubjectID: request.SubjectID, SubjectKind: request.SubjectKind,
		ClientID: request.ClientID, RPC: ReplaceSpecRPC, Result: result, Address: request.Address, RequestHash: decision.RequestHash,
		RuleVersion: decision.RuleVersion, Revision: revision, CommittedAt: committedAt, OwnerAccountID: request.OwnerAccountID,
	}
	if err := writeReceipt(ctx, tx, *receipt, request.RequestID, nil); err != nil {
		return nil, err
	}
	return receipt, nil
}

func saveRevision(ctx context.Context, tx pgx.Tx, address Address, base, revision int64, createdAt time.Time, snapshot *Snapshot) error {
	const insertRevision = `INSERT INTO iori.spec_revisions
		(account_id, project_id, application_id, environment_id, revision, normalization_version, created_at, digest, spec, component_fingerprints)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := tx.Exec(ctx, insertRevision, append(address.args(), revision, snapshot.NormalizationVersion,
		createdAt, snapshot.Digest, snapshot.Spec, snapshot.ComponentFingerprints)...)
	if err != nil {
		if fault := pgfault.Classify(err); fault.Is(pgfault.Check) && fault.Constraint == "vault_binding_available" {
			var fields []string
			if err := json.Unmarshal([]byte(fault.Detail), &fields); err == nil && len(fields) == 4 {
				return &VaultBindingUnavailableError{Kind: fields[0], ItemID: fields[1], Version: fields[2], Key: fields[3]}
			}
			return ErrVaultBindingUnavailable
		}
		return fmt.Errorf("write declaration revision: %w", err)
	}

	const advance = `INSERT INTO iori.spec_heads AS h (account_id, project_id, application_id, environment_id, revision)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (account_id, project_id, application_id, environment_id)
		DO UPDATE SET revision = EXCLUDED.revision WHERE h.revision = $6`
	tag, err := tx.Exec(ctx, advance, append(address.args(), revision, base)...)
	if err != nil {
		if fault := pgfault.Classify(err); fault.Is(pgfault.Check) {
			switch fault.Constraint {
			case "trusted_build_transition_open":
				return ErrTrustedBuildTransition
			case "route_retirement_limit":
				return ErrRouteRetirementLimit
			case "job_run_key_conflict":
				return &RunKeyConflictError{ComponentID: fault.Detail}
			case "database_requests_immutable":
				return ErrDatabaseRequestsImmutable
			}
		}
		return fmt.Errorf("advance declaration pointer: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrRevisionConflict
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	AssignControllerRPC  = "kacho.cloud.iori.v1.EnvironmentService.AssignController"
	ResultRequested      = "requested"
	MaxControllerTargets = 40
)

var (
	ErrAssignmentConflict = errors.New("controller assignment generation changed")
	ErrAssignmentLimit    = errors.New("controller project target limit reached")
)

type FenceTarget struct {
	Kind     string `json:"kind"`
	TargetID string `json:"targetId"`
}

type AssignmentRecord struct {
	Generation               int64
	ControllerSubjectID      string
	RequestedAt              time.Time
	ActivatedAt              *time.Time
	RequestedBoundary        time.Time
	ActivatedBoundary        *time.Time
	Targets                  []FenceTarget
	TargetsDigest            string
	InitialWorkloadPlacement bool
	InitialJobComponent      string
	ControllerHomeAccountID  string
}

type AssignmentState struct {
	Address                 Address
	Latest, Active          *AssignmentRecord
	Current                 *Snapshot
	TrustedBuild            TrustedBuildState
	RouteRetirements        []RouteRetirement
	WorkloadRetirements     []WorkloadRetirement
	MoreWorkloadRetirements bool
}

type AssignmentRequest struct {
	Receipt                                 Receipt
	RequestID, ControllerSubjectID          string
	ExpectedGeneration, ExpectedRevision    int64
	Targets                                 []FenceTarget
	TargetsDigest                           string
	InitialWorkloadPlacement                bool
	InitialJobComponent, ExpectedSpecDigest string
	ControllerHomeAccountID                 string
}

// RequestAssignment appends a pending generation and its receipt in one transaction.
func (s *Store) RequestAssignment(ctx context.Context, request AssignmentRequest) (*Receipt, error) {
	receipt := request.Receipt
	address := receipt.Address
	receipt.OwnerAccountID = receiptOwnerAccount(address, receipt.OwnerAccountID)
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const lock = `SELECT confirmed FROM iori.lock_environment($1, $2, $3, $4)`
		var confirmed bool
		err := tx.QueryRow(ctx, lock, address.args()...).Scan(&confirmed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
			return false, ErrNotFound
		}
		if err != nil {
			return false, fmt.Errorf("lock assignment environment: %w", err)
		}

		existing, err := findReceipt(ctx, tx, address, receipt.SubjectID, receipt.Key, receipt.OwnerAccountID, AssignControllerRPC)
		if err != nil {
			return false, err
		}
		if existing != nil {
			if !bytes.Equal(existing.RequestHash, receipt.RequestHash) || existing.RuleVersion != receipt.RuleVersion {
				return false, ErrIdempotencyConflict
			}
			receipt = *existing
			return true, nil
		}

		appendGeneration := `SELECT assigned_generation, assigned_at
			FROM iori.request_assignment($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
		if request.InitialWorkloadPlacement {
			appendGeneration = `SELECT assigned_generation, assigned_at
				FROM iori.request_initial_workload_assignment($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
		}
		args := append(address.args(), request.ControllerSubjectID, request.ExpectedGeneration, request.ExpectedRevision,
			request.Targets, request.TargetsDigest, receipt.ID)
		if request.InitialJobComponent != "" {
			if request.InitialWorkloadPlacement {
				return false, ErrAssignmentConflict
			}
			appendGeneration = `SELECT assigned_generation, assigned_at
				FROM iori.request_installation_job_assignment($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`
			args = append(args, request.ControllerHomeAccountID, request.InitialJobComponent, request.ExpectedSpecDigest)
		} else if request.ControllerHomeAccountID != "" {
			appendGeneration = `SELECT assigned_generation, assigned_at
				FROM iori.request_installation_workload_assignment($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`
			args = append(args, request.ControllerHomeAccountID)
		}
		if err := tx.QueryRow(ctx, appendGeneration, args...).Scan(&receipt.AssignmentGeneration, &receipt.CommittedAt); err != nil {
			return false, assignmentWriteError(err)
		}
		receipt.RPC, receipt.Result, receipt.Revision = AssignControllerRPC, ResultRequested, 0
		receipt.CommittedAt = receipt.CommittedAt.UTC()
		if err := writeReceipt(ctx, tx, receipt, request.RequestID, nil); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return &receipt, nil
}

func assignmentWriteError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23514" {
		switch dbErr.ConstraintName {
		case "assignment_generation_cas", "trusted_build_transition_basis":
			return ErrAssignmentConflict
		case "assignment_revision_cas":
			return ErrRevisionConflict
		case "assignment_controller_target_limit":
			return ErrAssignmentLimit
		}
	}
	return fmt.Errorf("append assignment generation: %w", err)
}

func (s *Store) FindAssignmentReceipt(ctx context.Context, address Address, subject, key, ownerAccountID string) (*Receipt, error) {
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		receipt, err = findReceipt(ctx, tx, address, subject, key, receiptOwnerAccount(address, ownerAccountID), AssignControllerRPC)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

const assignmentRecordColumns = `g.generation, g.controller_subject_id, g.requested_at, a.activated_at,
	COALESCE(g.requested_boundary, g.requested_at + interval '1 second'),
	COALESCE(a.activated_boundary, a.activated_at + interval '1 second'), g.targets, g.targets_digest,
		g.initial_workload_placement, g.initial_job_component, g.controller_home_account_id`

// ReadAssignment returns the assignment, declaration, image policy, and open retirements in one snapshot.
// An activation is historical whenever its generation differs from the latest request.
func (s *Store) ReadAssignment(ctx context.Context, address Address) (AssignmentState, error) {
	var state AssignmentState
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := requireConfirmedReadEnvironment(ctx, tx, address); err != nil {
			return false, err
		}
		var err error
		state, err = readAssignmentState(ctx, tx, address)
		return true, err
	})
	if err != nil {
		return AssignmentState{}, err
	}
	return state, nil
}

func readAssignmentState(ctx context.Context, tx pgx.Tx, address Address) (AssignmentState, error) {
	const query = `SELECT ` + assignmentRecordColumns + `, g.generation = h.latest_generation
		FROM iori.assignment_heads AS h JOIN iori.assignment_generations AS g
		USING (account_id, project_id, application_id, environment_id)
		LEFT JOIN iori.assignment_activations AS a
		ON (a.account_id, a.project_id, a.application_id, a.environment_id, a.generation) =
			(g.account_id, g.project_id, g.application_id, g.environment_id, g.generation)
		AND a.generation = h.active_generation
		WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) = ($1, $2, $3, $4)
		AND g.generation IN (h.latest_generation, h.active_generation)`
	state := AssignmentState{Address: address}
	rows, err := tx.Query(ctx, query, address.args()...)
	if err != nil {
		return AssignmentState{}, fmt.Errorf("query environment assignment: %w", err)
	}
	type generationRow struct {
		record AssignmentRecord
		latest bool
	}
	generations, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (generationRow, error) {
		var generation generationRow
		err := scanAssignmentRecord(row, &generation.record, &generation.latest)
		return generation, err
	})
	if err != nil {
		return AssignmentState{}, fmt.Errorf("read environment assignment: %w", err)
	}
	for _, generation := range generations {
		if generation.latest {
			state.Latest = &generation.record
		}
		if generation.record.ActivatedAt != nil {
			state.Active = &generation.record
		}
	}
	state.Current, err = readCurrent(ctx, tx, address)
	if err != nil {
		return AssignmentState{}, err
	}
	state.TrustedBuild, err = readTrustedBuildState(ctx, tx, address)
	if err != nil {
		return AssignmentState{}, err
	}
	policy := &state.TrustedBuild
	if state.Latest != nil && (policy.TransitionOpen || (policy.Generation > 0 && policy.Mode != "closed")) {
		revision := int64(0)
		if state.Current != nil {
			revision = state.Current.Revision
		}
		policyGeneration := policy.Generation
		if !policy.TransitionOpen {
			policyGeneration--
		}
		policy.Transition, err = readBoundTrustedBuildTransition(ctx, tx, address, state.Latest, policyGeneration, revision, policy.TransitionOpen)
		if err != nil {
			return AssignmentState{}, err
		}
		if policy.Transition != nil && !policy.TransitionOpen {
			policy.Activation, err = readTrustedBuildActivation(ctx, tx, address, state.Latest.Generation)
			if err != nil {
				return AssignmentState{}, err
			}
		}
	}
	state.RouteRetirements, err = readRouteRetirements(ctx, tx, address)
	if err != nil {
		return AssignmentState{}, err
	}
	state.WorkloadRetirements, state.MoreWorkloadRetirements, err = readWorkloadRetirements(ctx, tx, address)
	return state, err
}

// ListAssignedControllerProjects reads only the candidate IDs for the supplied
// Account and controller. The caller must obtain fresh permission for each ID.
func (s *Store) ListAssignedControllerProjects(ctx context.Context, account, subject, after string, limit int) ([]string, error) {
	var projects []string
	err := s.protected(ctx, Address{AccountID: account}, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, `SELECT project_id FROM iori.controller_assigned_projects($1, $2, $3)
			ORDER BY project_id COLLATE pg_catalog."C"`, subject, after, limit)
		if err != nil {
			return false, fmt.Errorf("query controller projects: %w", err)
		}
		projects, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return false, fmt.Errorf("read controller projects: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return projects, nil
}

// ListInstallationControllerProjects reads current candidate Projects for one
// installation identity. The API proves Project access before disclosing them.
func (s *Store) ListInstallationControllerProjects(ctx context.Context, homeAccount, subject, after string, limit int) ([]Address, error) {
	var projects []Address
	err := s.protected(ctx, Address{AccountID: homeAccount}, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, `SELECT account_id, project_id FROM iori.installation_controller_projects($1, $2, $3)
			ORDER BY project_id COLLATE pg_catalog."C"`, subject, after, limit)
		if err != nil {
			return false, fmt.Errorf("query installation controller projects: %w", err)
		}
		projects, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Address, error) {
			var project Address
			err := row.Scan(&project.AccountID, &project.ProjectID)
			return project, err
		})
		if err != nil {
			return false, fmt.Errorf("read installation controller projects: %w", err)
		}
		return true, nil
	})
	return projects, err
}

// ListControllerTargets returns current targets in canonical environment-ID order.
// The latest assignment is complete. Current includes only the revision for list summaries.
func (s *Store) ListControllerTargets(ctx context.Context, project Address, subject string) ([]AssignmentState, error) {
	return s.listControllerTargets(ctx, project, subject, "")
}

// ListApplicationControllerTargets reads the complete set of current environments
// for an application's policy proof. Both snapshots must filter before LIMIT.
func (s *Store) ListApplicationControllerTargets(ctx context.Context, application Address, subject string) ([]AssignmentState, error) {
	if !validControllerApplication(application) || !ids.IsValid(subject, "sva") {
		return nil, ErrWorkloadEnrollmentInvalid
	}
	return s.listControllerTargets(ctx, application, subject, application.ApplicationID)
}

func validControllerApplication(a Address) bool {
	return ids.IsValid(a.AccountID, "acc") && ids.IsValid(a.ProjectID, "prj") &&
		jwsv1.ValidApplicationID(a.ApplicationID) && a.EnvironmentID == ""
}

func (s *Store) listControllerTargets(ctx context.Context, project Address, subject, applicationID string) ([]AssignmentState, error) {
	const query = `SELECT ` + assignmentRecordColumns + `,
		h.account_id, h.project_id, h.application_id, h.environment_id, spec.revision
		FROM iori.assignment_heads AS h JOIN iori.assignment_generations AS g
		USING (account_id, project_id, application_id, environment_id)
		JOIN iori.environments AS e USING (account_id, project_id, application_id, environment_id)
		JOIN iori.applications AS app USING (account_id, project_id, application_id)
		LEFT JOIN iori.spec_heads AS spec USING (account_id, project_id, application_id, environment_id)
		LEFT JOIN iori.assignment_activations AS a
		ON (a.account_id, a.project_id, a.application_id, a.environment_id, a.generation) =
			(h.account_id, h.project_id, h.application_id, h.environment_id, h.active_generation)
		AND a.generation = h.latest_generation
		WHERE (h.account_id, h.project_id, h.controller_subject_id) = ($1, $2, $3)
		AND ($5::text = '' OR h.application_id = $5)
		AND e.confirmed AND app.confirmed AND g.generation = h.latest_generation
		ORDER BY h.environment_id COLLATE pg_catalog."C" LIMIT $4`
	var states []AssignmentState
	err := s.protected(ctx, project, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, project.AccountID, project.ProjectID, subject, MaxControllerTargets+1, applicationID)
		if err != nil {
			return false, fmt.Errorf("query controller targets: %w", err)
		}
		states, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (AssignmentState, error) {
			var state AssignmentState
			var record AssignmentRecord
			var revision *int64
			err := scanAssignmentRecord(row, &record, &state.Address.AccountID, &state.Address.ProjectID,
				&state.Address.ApplicationID, &state.Address.EnvironmentID, &revision)
			if err != nil {
				return AssignmentState{}, err
			}
			state.Latest = &record
			if record.ActivatedAt != nil {
				state.Active = &record
			}
			if revision != nil {
				state.Current = &Snapshot{Revision: *revision}
			}
			return state, nil
		})
		if err != nil {
			return false, fmt.Errorf("read controller targets: %w", err)
		}
		if len(states) > MaxControllerTargets {
			return false, errors.New("current controller target count exceeds the enforced limit")
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return states, nil
}

func scanAssignmentRecord(row pgx.Row, record *AssignmentRecord, trailing ...any) error {
	fields := []any{&record.Generation, &record.ControllerSubjectID, &record.RequestedAt, &record.ActivatedAt,
		&record.RequestedBoundary, &record.ActivatedBoundary, &record.Targets, &record.TargetsDigest,
		&record.InitialWorkloadPlacement, &record.InitialJobComponent, &record.ControllerHomeAccountID}
	if err := row.Scan(append(fields, trailing...)...); err != nil {
		return err
	}
	record.RequestedAt = record.RequestedAt.UTC()
	record.RequestedBoundary = record.RequestedBoundary.UTC()
	if record.ActivatedAt != nil {
		activatedAt := record.ActivatedAt.UTC()
		record.ActivatedAt = &activatedAt
	}
	if record.ActivatedBoundary != nil {
		boundary := record.ActivatedBoundary.UTC()
		record.ActivatedBoundary = &boundary
	}
	return nil
}

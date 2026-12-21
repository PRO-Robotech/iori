// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const maxJobTemplateBytes = 512 << 10

// MaxJobDeliveryProfileBytes bounds the private profile, including physical KV metadata.
const MaxJobDeliveryProfileBytes = 256 << 10

var (
	jobPlanLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	jobPlanDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

	// ErrJobPlanConflict means a different approval occupies this exact run scope.
	ErrJobPlanConflict = fmt.Errorf("%w: a different protected Job plan is already saved", jobledger.ErrConflict)
)

// JobPlanSelection identifies a protected Job launch for one assignment and
// declaration pair. Gate.Open is true for the approved run described by Key.
type JobPlanSelection struct {
	Gate jobledger.Gate
	Key  jobledger.Key
}

// ApprovedJobPlan holds the pre-default template. Plan.ImageDigest is the
// declared reference digest and ManifestDigest is the selected OCI manifest.
// SnapshotDigest binds the exact committed SpecSnapshot used at approval.
// DeliveryProfile is private and can be nil on earlier template-only approvals.
type ApprovedJobPlan struct {
	Selection                    JobPlanSelection
	Plan                         jobledger.Plan
	DefinitionDigest             string
	SnapshotDigest               string
	ChangeDigest, ManifestDigest string
	DeliveryProfile              json.RawMessage
	ApprovedAt, ReadAt           time.Time
}

// JobPostgresStore uses the separately admitted Job plan login.
type JobPostgresStore struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

// OpenJobPostgresStore admits an external owner's writer in its own database.
func OpenJobPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*JobPostgresStore, error) {
	return openJobPostgresStore(ctx, config, authority, func(ctx context.Context, conn *pgx.Conn) error {
		return store.CheckJobPlanWriterGrants(ctx, conn)
	})
}

// OpenKindJobPostgresStore opens the installed proxy's dedicated mTLS login.
// The connection can be admitted before the proxy starts serving. Operations
// require a current Job plan grant observation from the WAL controller.
func OpenKindJobPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*JobPostgresStore, error) {
	if !store.InstalledDatabaseLogin(config, store.ContractJobPlan.Login()) {
		return nil, jobledger.ErrUnavailable
	}
	return openContractJobPostgresStore(ctx, config, authority)
}

func openContractJobPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority) (*JobPostgresStore, error) {
	scoped, err := store.RequireDatabaseContract(authority, store.ContractJobPlan)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	return openJobPostgresStore(ctx, config, scoped, func(ctx context.Context, conn *pgx.Conn) error {
		return store.AuthenticateJournalSession(ctx, conn, store.ContractJobPlan)
	})
}

func openJobPostgresStore(ctx context.Context, config *pgxpool.Config, authority store.WALAuthority,
	admit func(context.Context, *pgx.Conn) error,
) (*JobPostgresStore, error) {
	if config == nil || config.ConnConfig == nil || authority == nil {
		return nil, jobledger.ErrUnavailable
	}
	pool, err := openPlanPool(ctx, config, admit)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	return &JobPostgresStore{pool: pool, authority: authority}, nil
}

func (s *JobPostgresStore) Close() { s.pool.Close() }

const jobPlanKey = store.JobPlanKeyColumns

const jobPlanValues = store.JobPlanValueColumns

const jobPlanPredicate = `installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4
	AND environment_id = $5 AND owner_id = $6 AND target_id = $7 AND controller_id = $8 AND assignment_generation = $9
	AND spec_revision = $10 AND protected_targets_digest = $11 AND component_id = $12 AND run_key = $13`

func (s JobPlanSelection) args() []any {
	gate, address := s.Gate, s.Gate.Scope.Address
	return []any{gate.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
		gate.Scope.OwnerID, gate.Scope.TargetID, gate.ControllerID, gate.Pair.Generation, gate.Pair.Revision,
		gate.Pair.TargetsDigest, s.Key.ComponentID, s.Key.RunKey}
}

func (s JobPlanSelection) valid() bool {
	gate, key, address := s.Gate, s.Key, s.Gate.Scope.Address
	return gate.Open && gate.Pair.Generation > 0 && gate.Pair.Revision > 0 && jobPlanDigest.MatchString(gate.Pair.TargetsDigest) &&
		jwsv1.ValidID(gate.Scope.InstallationID) && jwsv1.ValidID(gate.Scope.OwnerID) && jwsv1.ValidID(gate.Scope.TargetID) &&
		jwsv1.ValidID(gate.ControllerID) && jobPlanLabel.MatchString(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		key.InstallationID == gate.Scope.InstallationID && key.Address == address && jobPlanLabel.MatchString(key.ComponentID) &&
		jwsv1.ValidID(key.RunKey)
}

func canonicalJobPlan(record ApprovedJobPlan) (ApprovedJobPlan, error) {
	selection, plan := record.Selection, record.Plan
	address := selection.Gate.Scope.Address
	if !selection.valid() || !jobPlanDigest.MatchString(record.DefinitionDigest) || !jobPlanDigest.MatchString(record.SnapshotDigest) ||
		!jobPlanDigest.MatchString(plan.ImageDigest) || !jobPlanDigest.MatchString(record.ManifestDigest) ||
		!jwsv1.ValidID(plan.Slot.ClusterID) || !jwsv1.ValidID(plan.Slot.NamespaceUID) || plan.Slot.Namespace != address.AccountID ||
		plan.Slot.Name != jobledger.JobName(selection.Key) || len(plan.PodTemplate) > maxJobTemplateBytes || !utf8.Valid(plan.PodTemplate) {
		return ApprovedJobPlan{}, jobledger.ErrInvalid
	}
	template, err := jcs.Transform(plan.PodTemplate)
	if err != nil || len(template) < 2 || len(template) > maxJobTemplateBytes || template[0] != '{' ||
		record.ChangeDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(template)) {
		return ApprovedJobPlan{}, jobledger.ErrInvalid
	}
	launch, ok := jobadmission.ReadProtectedTemplate(template, address.ApplicationID)
	if !ok || !record.matchesTemplate(launch) {
		return ApprovedJobPlan{}, jobledger.ErrInvalid
	}
	if record.DeliveryProfile != nil {
		if _, err := record.decodeDeliveryProfile(launch); err != nil {
			return ApprovedJobPlan{}, err
		}
		profile, err := jcs.Transform(record.DeliveryProfile)
		if err != nil || len(profile) > MaxJobDeliveryProfileBytes {
			return ApprovedJobPlan{}, jobledger.ErrInvalid
		}
		record.DeliveryProfile = profile
	}
	record.Plan.PodTemplate = template
	return record, nil
}

// DecodeDeliveryProfile binds the private metadata to a validated Job template
// and its exact selection. Older template-only approvals cannot authorize delivery.
func (record ApprovedJobPlan) DecodeDeliveryProfile() (*effectreadback.WorkloadPlan, jobadmission.ProtectedTemplate, error) {
	if !record.Selection.valid() {
		return nil, jobadmission.ProtectedTemplate{}, jobledger.ErrInvalid
	}
	if record.DeliveryProfile == nil {
		return nil, jobadmission.ProtectedTemplate{}, jobledger.ErrDenied
	}
	launch, ok := jobadmission.ReadProtectedTemplate(record.Plan.PodTemplate, record.Selection.Gate.Scope.Address.ApplicationID)
	if !ok || !record.matchesTemplate(launch) {
		return nil, jobadmission.ProtectedTemplate{}, jobledger.ErrInvalid
	}
	profile, err := record.decodeDeliveryProfile(launch)
	if err != nil {
		return nil, jobadmission.ProtectedTemplate{}, err
	}
	return profile, launch, nil
}

func (record ApprovedJobPlan) matchesTemplate(launch jobadmission.ProtectedTemplate) bool {
	pair := record.Selection.Gate.Pair
	return launch.Image.Digest == record.ManifestDigest && launch.Generation == strconv.FormatInt(pair.Generation, 10) &&
		launch.Revision == strconv.FormatInt(pair.Revision, 10)
}

func (record ApprovedJobPlan) decodeDeliveryProfile(launch jobadmission.ProtectedTemplate) (*effectreadback.WorkloadPlan, error) {
	if len(record.DeliveryProfile) > MaxJobDeliveryProfileBytes {
		return nil, jobledger.ErrInvalid
	}
	gate := record.Selection.Gate
	scope := statusevidence.Scope{Address: gate.Scope.Address, AssignmentGeneration: gate.Pair.Generation,
		SpecRevision: gate.Pair.Revision, ProtectedTargetsDigest: gate.Pair.TargetsDigest}
	profile, err := effectreadback.DecodeProtectedJobProfile(record.DeliveryProfile, scope,
		store.FenceTarget{Kind: "jobs", TargetID: gate.Scope.TargetID}, record.Selection.Key.ComponentID)
	if err != nil || profile.ClusterID != record.Plan.Slot.ClusterID || profile.NamespaceUID != record.Plan.Slot.NamespaceUID ||
		profile.ProfileID != launch.ProfileID || profile.ProfileDigest != launch.ProfileDigest || profile.LaunchPlanDigest != launch.LaunchPlanDigest ||
		profile.DirectDelivery.ConfigMap != launch.ConfigMap || profile.DirectDelivery.MaterialDigest != launch.MaterialDigest ||
		profile.DirectDelivery.SubjectTokenAudience != launch.SubjectAudience || profile.DirectDelivery.FederationTokenAudience != launch.FederationAudience {
		return nil, jobledger.ErrInvalid
	}
	return profile, nil
}

// PutApprovedJobPlan inserts exactly one approval at the selected coordinates.
// Exact retries recover the original timestamp after WAL confirmation.
func (s *JobPostgresStore) PutApprovedJobPlan(ctx context.Context, record ApprovedJobPlan) (ApprovedJobPlan, error) {
	if s == nil || s.pool == nil {
		return ApprovedJobPlan{}, jobledger.ErrUnavailable
	}
	if record.DeliveryProfile == nil {
		return ApprovedJobPlan{}, jobledger.ErrInvalid
	}
	record, err := canonicalJobPlan(record)
	if err != nil {
		return ApprovedJobPlan{}, err
	}
	var conflict bool
	err = store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		const insert = `INSERT INTO iori_job_plan.approved_plans (` + jobPlanKey + `, ` + jobPlanValues + `)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)
			ON CONFLICT (` + jobPlanKey + `) DO NOTHING RETURNING approved_at, pg_catalog.clock_timestamp()`
		plan := record.Plan
		args := append(record.Selection.args(), record.DefinitionDigest, record.SnapshotDigest, record.ChangeDigest,
			plan.ImageDigest, record.ManifestDigest, plan.Slot.ClusterID, plan.Slot.NamespaceUID, plan.Slot.Name,
			[]byte(plan.PodTemplate), []byte(record.DeliveryProfile))
		err := tx.QueryRow(ctx, insert, args...).Scan(&record.ApprovedAt, &record.ReadAt)
		if !errors.Is(err, pgx.ErrNoRows) {
			return true, err
		}
		// The statement after the unique-index conflict sees the winner's commit.
		saved, err := findJobPlan(ctx, tx, record.Selection)
		if err != nil || saved == nil {
			return false, jobledger.ErrUnavailable
		}
		conflict = !sameJobPlan(record, *saved)
		record = *saved
		return true, nil
	})
	if err != nil {
		return ApprovedJobPlan{}, jobMigrationApprovalWriteError(err)
	}
	if !validJobPlanTimes(record) {
		return ApprovedJobPlan{}, jobledger.ErrUnavailable
	}
	if conflict {
		return ApprovedJobPlan{}, ErrJobPlanConflict
	}
	record.ApprovedAt, record.ReadAt = record.ApprovedAt.UTC(), record.ReadAt.UTC()
	return record, nil
}

// FindApprovedJobPlan returns a saved approval or confirmed absence from an
// approved PostgreSQL snapshot. Every successful result is WAL confirmed.
func (s *JobPostgresStore) FindApprovedJobPlan(ctx context.Context, selection JobPlanSelection) (*ApprovedJobPlan, error) {
	if s == nil || s.pool == nil {
		return nil, jobledger.ErrUnavailable
	}
	if !selection.valid() {
		return nil, jobledger.ErrInvalid
	}
	var record *ApprovedJobPlan
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		record, err = findJobPlan(ctx, tx, selection)
		return true, err
	})
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	return record, nil
}

func findJobPlan(ctx context.Context, tx pgx.Tx, selection JobPlanSelection) (*ApprovedJobPlan, error) {
	const lookup = `SELECT ` + jobPlanValues + `, approved_at, pg_catalog.clock_timestamp()
		FROM ONLY iori_job_plan.approved_plans WHERE ` + jobPlanPredicate
	record := ApprovedJobPlan{Selection: selection}
	record.Plan.Slot.Namespace = selection.Gate.Scope.Address.AccountID
	plan := &record.Plan
	var template, profile []byte
	err := tx.QueryRow(ctx, lookup, selection.args()...).Scan(&record.DefinitionDigest, &record.SnapshotDigest,
		&record.ChangeDigest, &plan.ImageDigest, &record.ManifestDigest, &plan.Slot.ClusterID, &plan.Slot.NamespaceUID,
		&plan.Slot.Name, &template, &profile, &record.ApprovedAt, &record.ReadAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !validJobPlanTimes(record) {
		return nil, jobledger.ErrUnavailable
	}
	plan.PodTemplate = template
	record.DeliveryProfile = profile
	canonical, err := canonicalJobPlan(record)
	if err != nil || !bytes.Equal(canonical.Plan.PodTemplate, template) || !bytes.Equal(canonical.DeliveryProfile, profile) {
		return nil, jobledger.ErrUnavailable
	}
	canonical.ApprovedAt, canonical.ReadAt = canonical.ApprovedAt.UTC(), canonical.ReadAt.UTC()
	return &canonical, nil
}

func validJobPlanTimes(record ApprovedJobPlan) bool {
	return validApprovalTime(record.ApprovedAt) && validApprovalTime(record.ReadAt) && !record.ReadAt.Before(record.ApprovedAt)
}

func sameJobPlan(first, second ApprovedJobPlan) bool {
	return first.Selection == second.Selection && first.DefinitionDigest == second.DefinitionDigest && first.SnapshotDigest == second.SnapshotDigest &&
		first.ChangeDigest == second.ChangeDigest && first.ManifestDigest == second.ManifestDigest && first.Plan.Slot == second.Plan.Slot &&
		first.Plan.ImageDigest == second.Plan.ImageDigest && bytes.Equal(first.Plan.PodTemplate, second.Plan.PodTemplate) &&
		bytes.Equal(first.DeliveryProfile, second.DeliveryProfile)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const maxPostgresPodAttempts = 1024

var (
	podAttemptName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	podCreatorName = regexp.MustCompile(`^[!-~]{1,253}$`)
)

// PodAdmissionJob binds one physical Job to the admission profile that was
// active when its WAL reservation was first made.
type PodAdmissionJob struct {
	Ticket                      Ticket
	JobUID                      string
	ActivationID, ProfileDigest string
}

// PodAttemptCandidate is the final object and authenticated request observed
// at validating admission. It can still fail to persist in Kubernetes.
type PodAttemptCandidate struct {
	PodUID, PodName, AdmissionUID string
	ShapeDigest                   string
	CreatorName, CreatorUID       string
}

// PodAdmissionCut is one closed set of possible Pod CREATEs. Each candidate
// still needs authoritative resolution. The cut does not attest Pod births,
// any sandbox inventory, or native drain.
type PodAdmissionCut struct {
	Job             PodAdmissionJob
	PreregisteredAt time.Time
	ClosedAt        time.Time
	Candidates      []PodAttemptCandidate
}

func (j PodAdmissionJob) valid() bool {
	return j.Ticket.valid() && jwsv1.ValidJTI(j.JobUID) && jwsv1.ValidJTI(j.ActivationID) &&
		digestPattern.MatchString(j.ProfileDigest)
}

func (p PodAttemptCandidate) valid(jobUID string) bool {
	return jwsv1.ValidJTI(p.PodUID) && p.PodUID != jobUID && jwsv1.ValidJTI(p.AdmissionUID) &&
		len(p.PodName) <= 253 && podAttemptName.MatchString(p.PodName) && digestPattern.MatchString(p.ShapeDigest) &&
		podCreatorName.MatchString(p.CreatorName) && p.CreatorName != "system:anonymous" && jwsv1.ValidID(p.CreatorUID)
}

// RegisterPodAttempt is for the authenticated, final validating admission
// path, before returning Allow for a real CREATE. The caller verifies the live
// Job and namespace, the installed profile, and the final Pod shape. An exact
// retry may reuse a confirmed record while admission for this Job is open.
func (s *Postgres) RegisterPodAttempt(ctx context.Context, job PodAdmissionJob, candidate PodAttemptCandidate) error {
	if !job.valid() || !candidate.valid(job.JobUID) {
		return ErrInvalid
	}
	if !s.podAdmissionVerified {
		return ErrUnavailable
	}
	return s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockPostgresScope(ctx, tx, job.Ticket.Scope); err != nil {
			return err
		}
		gate, err := readPostgresGateRecord(ctx, tx, job.Ticket.Scope)
		if err != nil {
			return err
		}
		if gate == nil || gate.Gate != job.Ticket.openGate() {
			return ErrStale
		}
		lifetime, err := lockPodAdmissionLifetime(ctx, tx, job)
		if err != nil {
			return err
		}
		if lifetime.closedAt != nil || lifetime.retired || lifetime.fenceClaimed ||
			candidate.CreatorName != lifetime.creatorName || candidate.CreatorUID != lifetime.creatorUID {
			return ErrDenied
		}
		if gate.permit.Admission.ActivationBundleDigest != lifetime.admission.ActivationBundleDigest {
			return ErrStale
		}
		if lifetime.admission.Trusted() {
			if err := checkPostgresTrustedDeadline(ctx, tx, lifetime.admission.UsableUntil); err != nil {
				return err
			}
		}

		args := postgresRunKeyArgs(job.Ticket.Key)
		// Even a duplicate traverses the BEFORE INSERT guard, which locks
		// the activation FOR SHARE until the end of this transaction.
		const register = `INSERT INTO iori_job_ledger.pod_attempts (` + runKeyColumns + `,
			activation_id, job_uid, pod_uid, pod_name, admission_uid, shape_digest, creator_name, creator_uid)
			VALUES ($1, $2, $3, $4, $5::text::uuid, $6::text::uuid, $7::text::uuid, $8, $9::text::uuid, $10, $11, $12) ON CONFLICT DO NOTHING`
		tag, err := tx.Exec(ctx, register, append(args, job.ActivationID, job.JobUID, candidate.PodUID, candidate.PodName,
			candidate.AdmissionUID, candidate.ShapeDigest, candidate.CreatorName, candidate.CreatorUID)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		existing, err := scanPodAttempt(job.JobUID, tx.QueryRow(ctx, `SELECT `+podAttemptColumns+
			` FROM iori_job_ledger.pod_attempts WHERE `+runKeyPredicate+` AND pod_uid = $5::text::uuid`, append(args, candidate.PodUID)...))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if existing != candidate {
			return ErrConflict
		}
		return nil
	})
}

// ClosePodAdmission seals registration and reads the candidate set in one
// WAL-confirmed transaction. A Job reserved before verified activation has no
// lifetime row, so an empty journal cannot establish its coverage. The caller
// supplies settlement authorization for this physical Job independently. The
// exact current settlement gate is locked for the duration of the change.
// Retirement allows replay of an existing cut and prevents its first seal.
func (s *Postgres) ClosePodAdmission(ctx context.Context, gate Gate, job PodAdmissionJob) (PodAdmissionCut, error) {
	if !job.valid() {
		return PodAdmissionCut{}, ErrInvalid
	}
	return s.closePodAdmission(ctx, gate, job)
}

// CloseNativePodAdmission uses the installation profile attached to the run's
// original reservation. The caller must independently authorize settlement
// for this exact physical Job, as with ClosePodAdmission.
func (s *Postgres) CloseNativePodAdmission(ctx context.Context, gate Gate, ticket Ticket, jobUID string) (PodAdmissionCut, error) {
	if !ticket.valid() || !jwsv1.ValidJTI(jobUID) || ticket.Scope.InstallationID != "iori-mvp" ||
		ticket.Scope.OwnerID != "native-jobs" || ticket.Scope.TargetID != "native-jobs" || ticket.Slot.ClusterID != "iori-kind" ||
		ticket.Slot.Name != JobName(ticket.Key) || !jwsv1.ValidJTI(ticket.Slot.NamespaceUID) {
		return PodAdmissionCut{}, ErrInvalid
	}
	return s.closePodAdmission(ctx, gate, PodAdmissionJob{Ticket: ticket, JobUID: jobUID})
}

func (s *Postgres) closePodAdmission(ctx context.Context, gate Gate, requested PodAdmissionJob) (PodAdmissionCut, error) {
	if !gate.valid() || gate.Scope != requested.Ticket.Scope {
		return PodAdmissionCut{}, ErrInvalid
	}
	if !settlementEpochAllows(gate, requested.Ticket) {
		return PodAdmissionCut{}, ErrStale
	}
	if s == nil || !s.podAdmissionVerified || ctx == nil || ctx.Err() != nil {
		return PodAdmissionCut{}, ErrUnavailable
	}
	var cut PodAdmissionCut
	err := s.transaction(ctx, pgx.ReadWrite, func(tx pgx.Tx) error {
		if err := lockCurrentSettlementGate(ctx, tx, gate); err != nil {
			return err
		}
		job := requested
		if job.ActivationID == "" {
			var err error
			job, err = readNativePodAdmissionJob(ctx, tx, requested)
			if err != nil {
				return err
			}
		}
		lifetime, err := lockPodAdmissionLifetime(ctx, tx, job)
		if err != nil {
			return err
		}
		args := postgresRunKeyArgs(job.Ticket.Key)
		cut = PodAdmissionCut{Job: job, PreregisteredAt: lifetime.preregisteredAt.UTC()}
		if lifetime.closedAt == nil {
			if lifetime.retired {
				return ErrUnavailable
			}
			if err := tx.QueryRow(ctx, `UPDATE iori_job_ledger.pod_admission_lifetimes SET closed_at = pg_catalog.clock_timestamp()
				WHERE `+runKeyPredicate+` RETURNING closed_at`, args...).Scan(&cut.ClosedAt); err != nil {
				return err
			}
		} else {
			cut.ClosedAt = *lifetime.closedAt
		}
		cut.ClosedAt = cut.ClosedAt.UTC()

		rows, err := tx.Query(ctx, `SELECT `+podAttemptColumns+` FROM iori_job_ledger.pod_attempts WHERE `+
			runKeyPredicate+` ORDER BY pod_uid LIMIT $5`, append(args, maxPostgresPodAttempts+1)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			candidate, err := scanPodAttempt(job.JobUID, rows)
			if err != nil {
				return err
			}
			if len(cut.Candidates) >= maxPostgresPodAttempts {
				return ErrUnavailable
			}
			cut.Candidates = append(cut.Candidates, candidate)
		}
		return rows.Err()
	})
	if err != nil {
		return PodAdmissionCut{}, err
	}
	return cut, nil
}

// Read the historical activation by the full run key under the same
// settlement lock that protects the cut. Only a preregistered lifetime is
// eligible, including after a subsequent activation has replaced it.
func readNativePodAdmissionJob(ctx context.Context, tx pgx.Tx, job PodAdmissionJob) (PodAdmissionJob, error) {
	const query = `SELECT activation.activation_id::text, activation.profile_digest, activation.creator_uid
		FROM iori_job_ledger.pod_admission_lifetimes AS lifetime
		JOIN iori_job_ledger.pod_admission_activations AS activation USING (activation_id)
		WHERE (lifetime.installation_id, lifetime.environment_id, lifetime.component_id, lifetime.run_key) = ($1, $2, $3, $4)
			AND activation.installation_id = $1 AND activation.cluster_id = $5
			AND activation.object_namespace = $6 AND activation.namespace_uid = $7 AND activation.creator_name = $8`
	slot := job.Ticket.Slot
	args := append(postgresRunKeyArgs(job.Ticket.Key), slot.ClusterID, slot.Namespace, slot.NamespaceUID, kubeobserve.NativeJobPodCreator)
	var creatorUID string
	err := tx.QueryRow(ctx, query, args...).Scan(&job.ActivationID, &job.ProfileDigest, &creatorUID)
	if errors.Is(err, pgx.ErrNoRows) {
		return PodAdmissionJob{}, ErrUnavailable
	}
	if err != nil {
		return PodAdmissionJob{}, err
	}
	if !job.valid() || !jwsv1.ValidJTI(creatorUID) {
		return PodAdmissionJob{}, ErrUnavailable
	}
	return job, nil
}

type podAdmissionLifetime struct {
	preregisteredAt         time.Time
	closedAt                *time.Time
	creatorName, creatorUID string
	retired                 bool
	fenceClaimed            bool
	admission               PolicyAdmission
}

func lockPodAdmissionLifetime(ctx context.Context, tx pgx.Tx, job PodAdmissionJob) (podAdmissionLifetime, error) {
	entry, err := readPostgresEntry(ctx, tx, job.Ticket.Key, true)
	if err != nil {
		return podAdmissionLifetime{}, err
	}
	if entry == nil || entry.Ticket != job.Ticket || entry.State != Created ||
		entry.Object != (Physical{UID: job.JobUID, Kind: PhysicalRun}) {
		return podAdmissionLifetime{}, ErrDenied
	}
	const read = `SELECT lifetime.preregistered_at, lifetime.closed_at, activation.creator_name, activation.creator_uid,
		activation.retired_at IS NOT NULL
		FROM iori_job_ledger.pod_admission_lifetimes AS lifetime
		JOIN iori_job_ledger.pod_admission_activations AS activation USING (activation_id)
		WHERE (lifetime.installation_id, lifetime.environment_id, lifetime.component_id, lifetime.run_key) = ($1, $2, $3, $4)
			AND activation.activation_id = $5::text::uuid AND activation.profile_digest = $6
		FOR UPDATE OF lifetime`
	var lifetime podAdmissionLifetime
	lifetime.fenceClaimed, lifetime.admission = entry.FenceClaimed, entry.Admission
	args := append(postgresRunKeyArgs(job.Ticket.Key), job.ActivationID, job.ProfileDigest)
	err = tx.QueryRow(ctx, read, args...).Scan(&lifetime.preregisteredAt, &lifetime.closedAt, &lifetime.creatorName, &lifetime.creatorUID, &lifetime.retired)
	if errors.Is(err, pgx.ErrNoRows) {
		return podAdmissionLifetime{}, ErrUnavailable
	}
	return lifetime, err
}

const podAttemptColumns = `job_uid::text, pod_uid::text, pod_name, admission_uid::text, shape_digest, creator_name, creator_uid`

func scanPodAttempt(jobUID string, row pgx.Row) (PodAttemptCandidate, error) {
	var native string
	var candidate PodAttemptCandidate
	if err := row.Scan(&native, &candidate.PodUID, &candidate.PodName, &candidate.AdmissionUID, &candidate.ShapeDigest,
		&candidate.CreatorName, &candidate.CreatorUID); err != nil {
		return PodAttemptCandidate{}, err
	}
	if native != jobUID || !candidate.valid(jobUID) {
		return PodAttemptCandidate{}, ErrUnavailable
	}
	return candidate, nil
}

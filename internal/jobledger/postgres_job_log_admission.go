// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// ReadJobLogAdmission finds the final CREATE registration for a Pod of the
// current native Job, including after its admission set has closed. The caller
// independently checks the current ticket and the persisted Job and Pod.
func (s *Postgres) ReadJobLogAdmission(ctx context.Context, ticket Ticket, jobUID, podName, podUID string) (*PodAttemptCandidate, error) {
	if !ticket.valid() || ticket.Scope.InstallationID != "iori-mvp" || ticket.Scope.OwnerID != "native-jobs" ||
		ticket.Scope.TargetID != "native-jobs" || ticket.Pair.Generation != 1 || ticket.Slot.ClusterID != "iori-kind" ||
		ticket.Slot.Name != JobName(ticket.Key) || !jwsv1.ValidJTI(ticket.Slot.NamespaceUID) ||
		!jwsv1.ValidJTI(jobUID) || !jwsv1.ValidJTI(podUID) || podUID == jobUID || len(podName) > 253 || !podAttemptName.MatchString(podName) {
		return nil, ErrInvalid
	}
	if s == nil || !s.podAdmissionVerified || ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	var result *PodAttemptCandidate
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		gate, err := readPostgresGateRecord(ctx, tx, ticket.Scope)
		if errors.Is(err, ErrConflict) {
			return nil
		}
		if err != nil || gate == nil || gate.Gate != ticket.openGate() {
			return err
		}
		entry, err := readPostgresEntry(ctx, tx, ticket.Key, false)
		if errors.Is(err, ErrConflict) {
			return nil
		}
		if err != nil || entry == nil || entry.Ticket != ticket || entry.State != Created || entry.FenceClaimed ||
			entry.Object != (Physical{Kind: PhysicalRun, UID: jobUID}) {
			return err
		}
		opening := gate.permit.Admission
		opening.Gate = gate.Gate
		if opening != entry.Admission.epoch() {
			return nil
		}

		// The primary key includes the full run key and Pod UID. The lifetime
		// can be sealed after completion while its original activation is active.
		const query = `SELECT ` + podAttemptColumns + ` FROM ONLY iori_job_ledger.pod_attempts AS pod
			WHERE ` + runKeyPredicate + ` AND job_uid = $5::text::uuid AND pod_name = $6 AND pod_uid = $7::text::uuid
			AND EXISTS (
				SELECT FROM ONLY iori_job_ledger.pod_admission_lifetimes AS lifetime
				JOIN ONLY iori_job_ledger.pod_admission_activations AS activation USING (activation_id)
				WHERE (lifetime.installation_id, lifetime.environment_id, lifetime.component_id, lifetime.run_key, lifetime.activation_id) =
					(pod.installation_id, pod.environment_id, pod.component_id, pod.run_key, pod.activation_id)
				AND (activation.installation_id, activation.cluster_id, activation.object_namespace, activation.namespace_uid) = ($1, $8, $9, $10)
				AND activation.retired_at IS NULL AND activation.creator_name = $11
				AND (activation.creator_name, activation.creator_uid) = (pod.creator_name, pod.creator_uid)
			)`
		slot := ticket.Slot
		args := append(postgresRunKeyArgs(ticket.Key), jobUID, podName, podUID, slot.ClusterID, slot.Namespace, slot.NamespaceUID, kubeobserve.NativeJobPodCreator)
		candidate, err := scanPodAttempt(jobUID, tx.QueryRow(ctx, query, args...))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !jwsv1.ValidJTI(candidate.CreatorUID) {
			return ErrUnavailable
		}
		result = &candidate
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

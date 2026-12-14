// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// ReceiptLookup identifies one mounted Prepare marker and the original
// approved Job. The caller supplies the independently observed Pod and CREATE audit ID, and derives the
// expected Prepare query and bindings from the original approved plan.
type ReceiptLookup struct {
	Scope                  workloaddelivery.Scope
	Marker                 workloaddelivery.PrepareMarker
	Pod                    workloaddelivery.PrepareQuery
	Job                    workloadgrant.JobProvenance
	AuditID                string
	ProtectedTargetsDigest string
	ACLDigest              string
	Bindings               []workloaddelivery.Binding
}

func (q ReceiptLookup) slot() Slot {
	return Slot{InstallationID: q.Scope.InstallationID, AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID,
		ApplicationID: q.Scope.ApplicationID, EnvironmentID: q.Scope.EnvironmentID, ComponentID: q.Scope.ComponentID}
}

func (q ReceiptLookup) valid() bool {
	pod := q.Pod
	approval := workloadgrant.Approval{
		Scope: q.Scope, Query: pod, Job: q.Job, PodOwnerUID: q.Job.UID, RootControllerUID: q.Job.UID,
	}
	_, markerErr := workloaddelivery.EncodePrepareMarker(q.Marker)
	return markerErr == nil && q.Marker.Pod == pod && q.Scope.Valid() && jwsv1.ValidJTI(q.AuditID) && jwsv1.ValidJTI(q.Job.UID) &&
		jwsv1.ValidID(q.Job.TargetID) && approval.MatchesJob(q.Job.TargetID) &&
		pod.ProfileID == q.Scope.ProfileID && pod.LaunchPlanDigest == q.Scope.LaunchPlanDigest &&
		workloaddelivery.ValidMaterialDigest(q.Marker.ReceiptDigest) &&
		workloaddelivery.ValidMaterialDigest(q.ProtectedTargetsDigest) && workloaddelivery.ValidMaterialDigest(q.ACLDigest)
}

// ConfirmReceipt confirms the exact issuance identified by a mounted marker.
// It performs a read-only transaction and returns only the redacted receipt
// after the current database primary and WAL owner agree. It has no lookup by
// latest attempt and never confirms Pod execution or settlement.
func (s *Postgres) ConfirmReceipt(ctx context.Context, q ReceiptLookup) (Receipt, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil || q.slot() != s.slot || !q.valid() {
		return Receipt{}, ErrUnavailable
	}
	expectedBindings, err := projectBindings(q.Scope.VaultNamespace, q.Bindings)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	slot, marker, job := s.slot, q.Marker, q.Job
	const lookup = `SELECT recorded_at, metadata FROM ONLY iori_job_issuance.receipts
		WHERE installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4
		  AND environment_id = $5 AND component_id = $6 AND attempt_id = $7::text::uuid
		  AND run_key = $8 AND job_uid = $9::text::uuid AND pod_uid = $10::text::uuid AND receipt_digest = $11`
	var recordedAt time.Time
	err = store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var raw []byte
		err := tx.QueryRow(ctx, lookup, slot.InstallationID, slot.AccountID, slot.ProjectID, slot.ApplicationID,
			slot.EnvironmentID, slot.ComponentID, marker.AttemptID, job.RunKey, job.UID,
			q.Pod.PodUID, marker.ReceiptDigest).Scan(&recordedAt, &raw)
		defer clear(raw)
		if err != nil || !q.matches(raw, expectedBindings) || recordedAt.Year() < 1970 || recordedAt.Year() >= 10000 {
			return false, ErrUnavailable
		}
		return true, nil
	})
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnavailable
	}
	return Receipt{Digest: marker.ReceiptDigest, RecordedAt: recordedAt.UTC()}, nil
}

func (q ReceiptLookup) matches(raw []byte, expectedBindings []bindingProjection) bool {
	var got issuanceMetadata
	if len(raw) == 0 || len(raw) > 16<<10 || digest("iori-job-issuance-receipt-v1", raw) != q.Marker.ReceiptDigest ||
		!jwsv1.DecodeCanonical(raw, &got) {
		return false
	}
	pod, scope := q.Pod, q.Scope
	return got.Version == 1 && got.Slot == q.slot() && got.AttemptID == q.Marker.AttemptID && got.Job == q.Job &&
		got.ClusterID == scope.ClusterID && got.ProfileID == pod.ProfileID && got.ProfileDigest == scope.ProfileDigest &&
		got.LaunchPlanDigest == pod.LaunchPlanDigest && got.MaterialDigest == pod.MaterialDigest &&
		got.Pod == (podIdentity{Name: pod.PodName, UID: pod.PodUID, AuditID: q.AuditID,
			NamespaceUID: scope.NamespaceUID, ServiceAccountUID: scope.ServiceAccountUID}) &&
		got.Pair == (assignmentPair{Generation: scope.AssignmentGeneration, Revision: scope.Revision,
			TargetsDigest: q.ProtectedTargetsDigest}) &&
		got.ACLDigest == q.ACLDigest && got.Bindings != nil && slices.Equal(got.Bindings, expectedBindings)
}

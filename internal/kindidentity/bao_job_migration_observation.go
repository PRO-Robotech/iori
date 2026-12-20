// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const (
	JobMigrationObservationPath         = "/internal/iori/v1/job-migration-observation"
	JobMigrationObservationClaimPath    = "/internal/iori/v1/job-migration-observation-claim"
	JobMigrationObservationCompletePath = "/internal/iori/v1/job-migration-observation-complete"
	JobMigrationObservationLimit        = 16384
)

// JobMigrationObservationRequest carries the handoff locators and the exact
// lease version to be independently checked by the native Job observer.
type JobMigrationObservationRequest struct {
	Version   int                                    `json:"version"`
	Nonce     string                                 `json:"nonce"`
	Lease     dbordereffect.CNPGMigrationLeaseRecord `json:"lease"`
	Handoff   workloadfederation.JobMigrationHandoff `json:"handoff"`
	StartedAt time.Time                              `json:"startedAt"`
	Deadline  time.Time                              `json:"deadline"`
}

func (q JobMigrationObservationRequest) Valid(now time.Time) bool {
	request, h, w := q.Lease.Request, q.Handoff, q.Handoff.Witness
	run, slot, pod := w.Run, w.Run.Slot, w.Pod
	a, gate, key := request.Job.Address, run.Gate, request.Key
	return q.Version == 1 && jwsv1.ValidJTI(q.Nonce) && q.Lease.Valid() &&
		(q.Lease.Phase == dbordereffect.CNPGMigrationReserved || q.Lease.Phase == dbordereffect.CNPGMigrationIssued) &&
		!q.StartedAt.IsZero() && !now.Before(q.StartedAt) && now.Before(q.Deadline) &&
		q.StartedAt.Nanosecond()%1000 == 0 && q.Deadline.Nanosecond()%1000 == 0 &&
		q.Deadline.Sub(q.StartedAt) <= dborderowner.DatabaseProviderProbeLifetime && q.Deadline.Equal(h.ValidUntil) &&
		!q.Deadline.After(request.ExpiresAt) && request.Job.InstallationID == "iori-mvp" &&
		ids.IsValid(a.AccountID, "acc") && ids.IsValid(a.ProjectID, "prj") && jwsv1.ValidApplicationID(a.ApplicationID) &&
		key.Database.Namespace.ClusterID == "iori-kind" && key.Database.Namespace.Namespace == "prt-cnpg" &&
		gate.Open && gate.Scope == (jobledger.Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: a}) &&
		ids.IsValid(gate.ControllerID, "sva") && gate.Pair.Generation > 0 && gate.Pair.Revision > 0 &&
		workloaddelivery.ValidMaterialDigest(gate.Pair.TargetsDigest) && workloaddelivery.ValidMaterialDigest(run.DefinitionDigest) &&
		workloaddelivery.ValidMaterialDigest(run.ChangeDigest) && slot.ClusterID == "iori-kind" && slot.Namespace == a.AccountID &&
		jwsv1.ValidJTI(slot.NamespaceUID) && slot.Name == jobledger.JobName(run.Key) && workloaddelivery.ValidConfigMapName(pod.PodName) &&
		jwsv1.ValidID(pod.ProfileID) && workloaddelivery.ValidMaterialDigest(pod.LaunchPlanDigest) &&
		workloaddelivery.ValidMaterialDigest(pod.MaterialDigest) && w.Selection.Valid() &&
		w.Selection.DecisionID == key.DecisionID && w.Selection.ApprovalDigest == key.ApprovalDigest &&
		jwsv1.ValidJTI(h.AttemptID) && jwsv1.ValidJTI(w.ServiceAccountUID) && jwsv1.ValidJTI(w.AuditID) &&
		workloaddelivery.ValidMaterialDigest(h.Prepare.Digest) && h.Prepare.RecordedAt.Unix() > 0 && !h.Prepare.RecordedAt.After(q.StartedAt) &&
		workloaddelivery.ValidMaterialDigest(w.SpecDigest) && workloaddelivery.ValidMaterialDigest(w.ImageDigest) &&
		workloaddelivery.ValidMaterialDigest(w.TemplateDigest) && request.MatchesJobWitness(q.Witness())
}

func (q JobMigrationObservationRequest) Job() dbordereffect.CNPGMigrationJob {
	w := q.Handoff.Witness
	return dbordereffect.CNPGMigrationJob{Key: w.Run.Key, Gate: w.Run.Gate, SpecDigest: w.SpecDigest,
		DefinitionDigest: w.Run.DefinitionDigest, ImageDigest: w.ImageDigest}
}

func (q JobMigrationObservationRequest) Witness() dbordereffect.CNPGMigrationJobWitness {
	w := q.Handoff.Witness
	return dbordereffect.CNPGMigrationJobWitness{Run: w.Run, Pod: dbordereffect.CNPGMigrationPod{Name: w.Pod.PodName, UID: w.Pod.PodUID},
		ServiceAccountUID: w.ServiceAccountUID, PodAuditID: w.AuditID, ImageDigest: w.ImageDigest,
		AdmittedTemplateDigest: w.TemplateDigest, ValidUntil: q.Deadline}
}

type JobMigrationObservationPacket struct {
	Request JobMigrationObservationRequest             `json:"request"`
	Permit  dbordereffect.CNPGMigrationApprovalReceipt `json:"permit"`
}

type JobMigrationObservationResult struct {
	Nonce      string                                 `json:"nonce"`
	Worker     string                                 `json:"worker"`
	Witness    *dbordereffect.CNPGMigrationJobWitness `json:"witness,omitempty"`
	Denied     bool                                   `json:"denied,omitempty"`
	ObservedAt time.Time                              `json:"observedAt"`
	ValidUntil time.Time                              `json:"validUntil"`
}

func (r JobMigrationObservationResult) Valid(q JobMigrationObservationRequest, worker string, now time.Time) bool {
	if !q.Valid(now) || r.Nonce != q.Nonce || r.Worker != worker || !jwsv1.ValidJTI(worker) ||
		r.ObservedAt.IsZero() || r.ObservedAt.Before(q.StartedAt) || r.ObservedAt.After(now) ||
		r.ValidUntil.Nanosecond()%1000 != 0 || !now.Before(r.ValidUntil) || r.ValidUntil.After(q.Deadline) {
		return false
	}
	if r.Denied {
		return r.Witness == nil
	}
	expected := q.Witness()
	expected.ValidUntil = r.ValidUntil
	return r.Witness != nil && *r.Witness == expected
}

type JobMigrationObservationResponse struct {
	Request JobMigrationObservationRequest `json:"request"`
	Result  *JobMigrationObservationResult `json:"result,omitempty"`
}

type JobMigrationObservationClaim struct {
	Version   int    `json:"version"`
	Challenge string `json:"challenge"`
	Worker    string `json:"worker"`
}

func (q JobMigrationObservationClaim) Valid() bool {
	return q.Version == 1 && jwsv1.ValidJTI(q.Challenge) && jwsv1.ValidJTI(q.Worker)
}

type JobMigrationObservationClaimResponse struct {
	Claim   JobMigrationObservationClaim    `json:"claim"`
	Request *JobMigrationObservationRequest `json:"request,omitempty"`
}

type JobMigrationObservationComplete struct {
	Request JobMigrationObservationRequest `json:"request"`
	Result  JobMigrationObservationResult  `json:"result"`
}

type JobMigrationObservationAcknowledgment struct {
	Nonce  string `json:"nonce"`
	Worker string `json:"worker"`
}

func DecodeJobMigrationObservationPacket[T JobMigrationObservationRequest | JobMigrationObservationPacket |
	JobMigrationObservationResult | JobMigrationObservationClaim | JobMigrationObservationComplete](raw []byte, out *T) bool {
	return len(raw) <= JobMigrationObservationLimit && decodeBaoDatabaseControllerPacket(raw, out)
}

func ReadMigrationJobObservation(ctx context.Context, client *ownerhttp.Client, lease dbordereffect.CNPGMigrationLeaseRecord,
	handoff workloadfederation.JobMigrationHandoff, permit dbordereffect.CNPGMigrationApprovalReceipt,
) (dbordereffect.CNPGMigrationJobWitness, error) {
	var empty dbordereffect.CNPGMigrationJobWitness
	if ctx == nil || ctx.Err() != nil || client == nil {
		return empty, dborderowner.ErrUnavailable
	}
	started := time.Now().UTC().Truncate(time.Microsecond)
	deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	if handoff.ValidUntil.Before(deadline) {
		deadline = handoff.ValidUntil
	}
	if lease.Request.ExpiresAt.Before(deadline) {
		deadline = lease.Request.ExpiresAt
	}
	ctx, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	deadline, _ = ctx.Deadline()
	handoff.ValidUntil = deadline.UTC().Truncate(time.Microsecond)
	handoff.Prepare.RecordedAt = handoff.Prepare.RecordedAt.UTC()
	request := JobMigrationObservationRequest{Version: 1, Nonce: uuid.NewString(), Lease: lease,
		Handoff: handoff, StartedAt: started, Deadline: handoff.ValidUntil}
	if !request.Valid(time.Now()) || request.Job() != permit.Approval.Target.Job {
		return empty, dborderowner.ErrDenied
	}
	raw, err := json.Marshal(JobMigrationObservationPacket{Request: request, Permit: permit})
	if err != nil || len(raw) > JobMigrationObservationLimit {
		return empty, dborderowner.ErrInvalid
	}
	for ctx.Err() == nil {
		body, status, err := client.PostStatus(ctx, raw)
		switch {
		case err == nil && status == http.StatusOK:
			var reply JobMigrationObservationResponse
			if !decodeBaoDatabaseControllerPacket(body, &reply) || reply.Request != request {
				return empty, dborderowner.ErrDenied
			}
			if reply.Result != nil {
				result := reply.Result
				if !result.Valid(request, result.Worker, time.Now()) || result.Denied {
					return empty, dborderowner.ErrDenied
				}
				return *result.Witness, nil
			}
		case status >= http.StatusBadRequest && status < http.StatusInternalServerError:
			return empty, dborderowner.ErrDenied
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return empty, dborderowner.ErrUnavailable
}

func ClaimMigrationJobObservation(ctx context.Context, client *ownerhttp.Client, worker string) (*JobMigrationObservationRequest, error) {
	request := JobMigrationObservationClaim{Version: 1, Challenge: uuid.NewString(), Worker: worker}
	if !request.Valid() {
		return nil, dborderowner.ErrInvalid
	}
	var reply JobMigrationObservationClaimResponse
	if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil || reply.Claim != request ||
		(reply.Request != nil && !reply.Request.Valid(time.Now())) {
		return nil, dborderowner.ErrUnavailable
	}
	return reply.Request, nil
}

func CompleteMigrationJobObservation(ctx context.Context, client *ownerhttp.Client,
	request JobMigrationObservationRequest, result JobMigrationObservationResult,
) error {
	if !result.Valid(request, result.Worker, time.Now()) {
		return dborderowner.ErrInvalid
	}
	var ack JobMigrationObservationAcknowledgment
	err := postBaoDatabaseControllerPacket(ctx, client, JobMigrationObservationComplete{Request: request, Result: result}, &ack)
	if err != nil || ack.Nonce != request.Nonce || ack.Worker != result.Worker {
		return dborderowner.ErrUnavailable
	}
	return nil
}

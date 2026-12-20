// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const (
	JobMigrationBrokerIntentPath   = "/internal/iori/v1/job-migration-broker-intent"
	JobMigrationBrokerClaimPath    = "/internal/iori/v1/job-migration-broker-claim"
	JobMigrationBrokerLeasePath    = "/internal/iori/v1/job-migration-broker-lease"
	JobMigrationBrokerCompletePath = "/internal/iori/v1/job-migration-broker-complete"
	JobMigrationBrokerPacketLimit  = 24576
	JobMigrationBrokerClaimLimit   = 25 * time.Second

	JobMigrationBrokerIssue   = "issue"
	JobMigrationBrokerDrain   = "drain"
	JobMigrationBrokerIssued  = "issued"
	JobMigrationBrokerDrained = "drained"
)

// JobMigrationBrokerIntent is public execution state. In particular, the
// sealed human permit authorizes only the same Job and exact control lease.
type JobMigrationBrokerIntent struct {
	RecipientUID string                                      `json:"recipientUid"`
	Version      int                                         `json:"version"`
	Operation    string                                      `json:"operation"`
	Lease        dbordereffect.CNPGMigrationLeaseRecord      `json:"lease"`
	Handoff      *workloadfederation.JobMigrationHandoff     `json:"handoff,omitempty"`
	Permit       *dbordereffect.CNPGMigrationApprovalReceipt `json:"permit,omitempty"`
}

func (i JobMigrationBrokerIntent) Valid(now time.Time) bool {
	lease := i.Lease
	if i.Version != 1 || !jwsv1.ValidJTI(i.RecipientUID) || !lease.Valid() || lease.Request.Job.InstallationID != "iori-mvp" ||
		lease.Request.Key.Database.Namespace.Namespace != "prt-cnpg" || lease.Request.Key.Database.Namespace.ClusterID != "iori-kind" {
		return false
	}
	switch i.Operation {
	case JobMigrationBrokerDrain:
		return lease.Phase == dbordereffect.CNPGMigrationClosing && i.Handoff == nil && i.Permit == nil
	case JobMigrationBrokerIssue:
		if lease.Phase != dbordereffect.CNPGMigrationReserved || i.Handoff == nil || i.Permit == nil ||
			!i.Handoff.ValidUntil.Equal(lease.Request.ExpiresAt) || !now.Before(i.Handoff.ValidUntil) {
			return false
		}
		h := *i.Handoff
		started := now.UTC().Truncate(time.Microsecond)
		h.ValidUntil = minTime(started.Add(time.Second), h.ValidUntil)
		q := JobMigrationObservationRequest{Version: 1, Nonce: lease.Request.Key.DecisionID, Lease: lease,
			Handoff: h, StartedAt: started, Deadline: h.ValidUntil}
		return q.Valid(now) && q.Job() == i.Permit.Approval.Target.Job
	default:
		return false
	}
}

// Matches compares the durable action. The first confirmed Prepare locator
// remains in use when the same authorized Pod initiates a fresh attempt.
func (i JobMigrationBrokerIntent) Matches(other JobMigrationBrokerIntent) bool {
	if i.Version != other.Version || i.Operation != other.Operation || i.RecipientUID != other.RecipientUID || i.Lease != other.Lease ||
		(i.Handoff == nil) != (other.Handoff == nil) || (i.Permit == nil) != (other.Permit == nil) {
		return false
	}
	return (i.Handoff == nil || i.Handoff.Witness == other.Handoff.Witness) &&
		(i.Permit == nil || (i.Permit.Approval == other.Permit.Approval && bytes.Equal(i.Permit.Signature, other.Permit.Signature)))
}

type JobMigrationBrokerResult struct {
	Outcome string                                  `json:"outcome"`
	SQL     *dbordereffect.CNPGMigrationSQLIdentity `json:"sql,omitempty"`
}

func (r JobMigrationBrokerResult) Valid(intent JobMigrationBrokerIntent) bool {
	switch r.Outcome {
	case JobMigrationBrokerIssued:
		return intent.Operation == JobMigrationBrokerIssue && r.SQL != nil && r.SQL.ConfirmedLease(intent.Lease)
	case JobMigrationBrokerDrained:
		return intent.Operation == JobMigrationBrokerDrain && r.SQL == nil
	default:
		return false
	}
}

type JobMigrationBrokerIntentReply struct {
	Intent JobMigrationBrokerIntent  `json:"intent"`
	Result *JobMigrationBrokerResult `json:"result,omitempty"`
}

type JobMigrationBrokerClaim struct {
	Version   int    `json:"version"`
	Challenge string `json:"challenge"`
	Worker    string `json:"worker"`
}

func (r JobMigrationBrokerClaim) Valid() bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Challenge) && jwsv1.ValidJTI(r.Worker)
}

type JobMigrationBrokerWork struct {
	Intent JobMigrationBrokerIntent `json:"intent"`
	Worker string                   `json:"worker"`
	Claim  string                   `json:"claim"`
	Until  time.Time                `json:"until"`
}

func (r JobMigrationBrokerWork) Valid(now time.Time) bool {
	return jwsv1.ValidJTI(r.Claim) && jwsv1.ValidJTI(r.Worker) && now.Before(r.Until) &&
		r.Until.Sub(now) <= JobMigrationBrokerClaimLimit && r.Intent.Valid(now) &&
		(r.Intent.Operation == JobMigrationBrokerDrain || !r.Until.After(r.Intent.Lease.Request.ExpiresAt))
}

type JobMigrationBrokerClaimReply struct {
	Claim JobMigrationBrokerClaim `json:"claim"`
	Work  *JobMigrationBrokerWork `json:"work,omitempty"`
}

type JobMigrationBrokerLeaseReply struct {
	Worker string                                 `json:"worker"`
	Claim  string                                 `json:"claim"`
	Lease  dbordereffect.CNPGMigrationLeaseRecord `json:"lease"`
}

type JobMigrationBrokerCompletion struct {
	Work   JobMigrationBrokerWork   `json:"work"`
	Result JobMigrationBrokerResult `json:"result"`
}

type JobMigrationBrokerAck struct {
	Worker string `json:"worker"`
	Claim  string `json:"claim"`
}

func DecodeJobMigrationBrokerPacket[T JobMigrationBrokerIntent | JobMigrationBrokerClaim |
	JobMigrationBrokerWork | JobMigrationBrokerCompletion](raw []byte, out *T) bool {
	return len(raw) <= JobMigrationBrokerPacketLimit && decodeBaoDatabaseControllerPacket(raw, out)
}

func AwaitJobMigrationBrokerResult(ctx context.Context, client *ownerhttp.Client, intent JobMigrationBrokerIntent) (JobMigrationBrokerResult, error) {
	var empty JobMigrationBrokerResult
	if client == nil || ctx == nil || ctx.Err() != nil || !intent.Valid(time.Now()) {
		return empty, dborderowner.ErrUnavailable
	}
	body, err := json.Marshal(intent)
	if err != nil || len(body) > JobMigrationBrokerPacketLimit {
		return empty, dborderowner.ErrInvalid
	}
	for ctx.Err() == nil && intent.Valid(time.Now()) {
		raw, status, err := client.PostStatus(ctx, body)
		if err == nil && status == http.StatusOK {
			var reply JobMigrationBrokerIntentReply
			if !decodeBaoDatabaseControllerPacket(raw, &reply) || !intent.Matches(reply.Intent) {
				return empty, dborderowner.ErrUnavailable
			}
			if reply.Result != nil {
				if !reply.Result.Valid(intent) {
					return empty, dborderowner.ErrUnavailable
				}
				return *reply.Result, nil
			}
		} else if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
			return empty, dborderowner.ErrDenied
		}
		delay := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			delay.Stop()
		case <-delay.C:
		}
	}
	return empty, dborderowner.ErrUnavailable
}

func ClaimJobMigrationBrokerWork(ctx context.Context, client *ownerhttp.Client, worker string) (*JobMigrationBrokerWork, error) {
	q := JobMigrationBrokerClaim{Version: 1, Challenge: uuid.NewString(), Worker: worker}
	if !q.Valid() {
		return nil, dborderowner.ErrInvalid
	}
	var reply JobMigrationBrokerClaimReply
	if err := postBaoDatabaseControllerPacket(ctx, client, q, &reply); err != nil || reply.Claim != q ||
		(reply.Work != nil && (reply.Work.Worker != worker || reply.Work.Claim != q.Challenge || !reply.Work.Valid(time.Now()))) {
		return nil, dborderowner.ErrUnavailable
	}
	return reply.Work, nil
}

func ConfirmJobMigrationBrokerLease(ctx context.Context, client *ownerhttp.Client, work JobMigrationBrokerWork) (dbordereffect.CNPGMigrationLeaseRecord, error) {
	var empty dbordereffect.CNPGMigrationLeaseRecord
	var reply JobMigrationBrokerLeaseReply
	if err := postBaoDatabaseControllerPacket(ctx, client, work, &reply); err != nil ||
		reply.Worker != work.Worker || reply.Claim != work.Claim || reply.Lease != work.Intent.Lease {
		return empty, dborderowner.ErrUnavailable
	}
	return reply.Lease, nil
}

func CompleteJobMigrationBrokerWork(ctx context.Context, client *ownerhttp.Client,
	work JobMigrationBrokerWork, result JobMigrationBrokerResult,
) error {
	if !work.Valid(time.Now()) || !result.Valid(work.Intent) {
		return dborderowner.ErrInvalid
	}
	var reply JobMigrationBrokerAck
	err := postBaoDatabaseControllerPacket(ctx, client, JobMigrationBrokerCompletion{Work: work, Result: result}, &reply)
	if err != nil || reply.Worker != work.Worker || reply.Claim != work.Claim {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

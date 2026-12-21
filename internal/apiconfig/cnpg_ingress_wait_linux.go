//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"container/list"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const (
	cnpgIngressWaitLimit    = 128
	cnpgIngressWaitAttempts = 3
	cnpgIngressLongPoll     = 500 * time.Millisecond

	cnpgIngressWaitOK          = "ok"
	cnpgIngressWaitDenied      = "denied"
	cnpgIngressWaitUnavailable = "unavailable"
)

// A ticket contains the public coordinates and deadline of one observation attempt.
type cnpgIngressWaitTicket struct {
	ID       string                                   `json:"id"`
	Deadline time.Time                                `json:"deadline"`
	Intent   *cnpgNetworkIntent                       `json:"intent,omitempty"`
	Lease    *dbordereffect.CNPGMigrationLeaseRequest `json:"lease,omitempty"`
	Witness  *workloadfederation.JobMigrationWitness  `json:"witness,omitempty"`
}

type cnpgIngressWaitResult struct {
	ID         string     `json:"id"`
	Code       string     `json:"code"`
	ValidUntil *time.Time `json:"validUntil,omitempty"`
}

type cnpgIngressWaitQueue struct {
	ctx context.Context

	mu      sync.Mutex
	waiting list.List
	pending map[*cnpgIngressWait]struct{}
	issued  map[string]*cnpgIngressWait
	changed chan struct{}
}

type cnpgIngressWait struct {
	ticket cnpgIngressWaitTicket // The caller's deadline and intent remain fixed.
	ctx    context.Context
	result chan cnpgIngressWaitResult
	queued *list.Element

	attemptIDs [cnpgIngressWaitAttempts]string
	attempts   int
	claimUntil time.Time
}

func newCNPGIngressWaitQueue(ctx context.Context) *cnpgIngressWaitQueue {
	return &cnpgIngressWaitQueue{ctx: ctx, pending: make(map[*cnpgIngressWait]struct{}),
		issued: make(map[string]*cnpgIngressWait), changed: make(chan struct{})}
}

func (q *cnpgIngressWaitQueue) workload(ctx context.Context, intent cnpgNetworkIntent, until time.Time) error {
	now := time.Now()
	if ctx == nil || ctx.Err() != nil || !now.Before(until) || !intent.valid() {
		return dborderowner.ErrDenied
	}
	intent.Bindings = slices.Clone(intent.Bindings)
	until = earlierCNPGIngressDeadline(until, now.Add(workloaddelivery.MaxDeploymentPrepareDuration))
	switch q.wait(ctx, cnpgIngressWaitTicket{Deadline: until, Intent: &intent}) {
	case cnpgIngressWaitOK:
		return nil
	case cnpgIngressWaitDenied:
		return dborderowner.ErrDenied
	default:
		return dborderowner.ErrUnavailable
	}
}

func (q *cnpgIngressWaitQueue) migration(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest,
	witness workloadfederation.JobMigrationWitness,
) error {
	if ctx == nil || ctx.Err() != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	now := time.Now()
	if !now.Before(lease.ExpiresAt) || !validCNPGIngressWaitMigration(lease, witness) {
		return workloadfederation.ErrApprovalDenied
	}
	until := earlierCNPGIngressDeadline(lease.ExpiresAt, now.Add(workloaddelivery.MaxPrepareDuration))
	switch q.wait(ctx, cnpgIngressWaitTicket{Deadline: until, Lease: &lease, Witness: &witness}) {
	case cnpgIngressWaitOK:
		return nil
	case cnpgIngressWaitDenied:
		return workloadfederation.ErrApprovalDenied
	default:
		return workloadfederation.ErrApprovalUnavailable
	}
}

func (q *cnpgIngressWaitQueue) wait(ctx context.Context, ticket cnpgIngressWaitTicket) string {
	if q == nil || q.ctx == nil || q.ctx.Err() != nil {
		return cnpgIngressWaitUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, ticket.Deadline)
	defer cancel()
	ticket.Deadline, _ = ctx.Deadline()
	entry := &cnpgIngressWait{ticket: ticket, ctx: ctx, result: make(chan cnpgIngressWaitResult, 1)}

	q.mu.Lock()
	if len(q.pending) >= cnpgIngressWaitLimit || !entry.live(time.Now()) || q.ctx.Err() != nil {
		q.mu.Unlock()
		return cnpgIngressWaitUnavailable
	}
	entry.queued = q.waiting.PushBack(entry)
	q.pending[entry] = struct{}{}
	close(q.changed)
	q.changed = make(chan struct{})
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		q.remove(entry)
		q.mu.Unlock()
	}()

	select {
	case result := <-entry.result:
		now := time.Now()
		if entry.live(now) && q.ctx.Err() == nil && (result.Code != cnpgIngressWaitOK || now.Before(*result.ValidUntil)) {
			return result.Code
		}
	case <-ctx.Done():
	case <-q.ctx.Done():
	}
	return cnpgIngressWaitUnavailable
}

func (q *cnpgIngressWaitQueue) pull(ctx context.Context) (*cnpgIngressWaitTicket, error) {
	if q == nil || q.ctx == nil || ctx == nil {
		return nil, dborderowner.ErrUnavailable
	}
	until := time.Now().Add(cnpgIngressLongPoll)
	timer := time.NewTimer(cnpgIngressLongPoll)
	defer timer.Stop()

	for {
		q.mu.Lock()
		if err := ctx.Err(); err != nil {
			q.mu.Unlock()
			return nil, err
		}
		if q.ctx.Err() != nil {
			q.mu.Unlock()
			return nil, dborderowner.ErrUnavailable
		}
		now := time.Now()
		if !now.Before(until) {
			q.mu.Unlock()
			return nil, nil
		}
		wakeAt := q.requeue(now, until)
		if first := q.waiting.Front(); first != nil {
			ticket, err := q.claim(first.Value.(*cnpgIngressWait), now)
			q.mu.Unlock()
			return ticket, err
		}
		changed := q.changed
		q.mu.Unlock()

		timer.Reset(time.Until(wakeAt))
		select {
		case <-changed:
		case <-timer.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-q.ctx.Done():
			return nil, dborderowner.ErrUnavailable
		}
	}
}

// requeue requires q.mu. Only the pull path scans pending requests. A retry
// goes behind existing work and its previous ID stops accepting results.
func (q *cnpgIngressWaitQueue) requeue(now, wakeAt time.Time) time.Time {
	for entry := range q.pending {
		if !entry.live(now) {
			q.remove(entry)
			continue
		}
		if entry.queued != nil {
			continue
		}
		if now.Before(entry.claimUntil) {
			wakeAt = earlierCNPGIngressDeadline(wakeAt, entry.claimUntil)
			continue
		}
		entry.queued = q.waiting.PushBack(entry)
	}
	return wakeAt
}

// claim requires q.mu.
func (q *cnpgIngressWaitQueue) claim(entry *cnpgIngressWait, now time.Time) (*cnpgIngressWaitTicket, error) {
	random, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	id := random.String()
	if q.issued[id] != nil {
		return nil, dborderowner.ErrUnavailable
	}
	ticket := entry.ticket
	ticket.ID = id
	remaining := ticket.Deadline.Sub(now)
	// Preserve most of the budget for the later attempts. Keep the last
	// attempt alive until the caller's deadline so slow reconciliation can finish.
	switch entry.attempts {
	case 0:
		ticket.Deadline = now.Add(max(time.Nanosecond, min(remaining/5, 2*cnpgNetworkRecheckInterval)))
	case 1:
		ticket.Deadline = now.Add(max(time.Nanosecond, min(remaining/3, 4*cnpgNetworkRecheckInterval)))
	}
	entry.attemptIDs[entry.attempts] = id
	entry.attempts++
	entry.claimUntil = ticket.Deadline
	q.issued[id] = entry
	q.waiting.Remove(entry.queued)
	entry.queued = nil
	return &ticket, nil
}

func (q *cnpgIngressWaitQueue) complete(result cnpgIngressWaitResult) error {
	if q == nil || q.ctx == nil {
		return dborderowner.ErrUnavailable
	}
	if !jwsv1.ValidJTI(result.ID) {
		return dborderowner.ErrInvalid
	}
	switch result.Code {
	case cnpgIngressWaitOK:
		if result.ValidUntil == nil {
			return dborderowner.ErrInvalid
		}
		until := *result.ValidUntil
		result.ValidUntil = &until
	case cnpgIngressWaitDenied, cnpgIngressWaitUnavailable:
		if result.ValidUntil != nil {
			return dborderowner.ErrInvalid
		}
	default:
		return dborderowner.ErrInvalid
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	entry := q.issued[result.ID]
	now := time.Now()
	if entry == nil || entry.queued != nil || result.ID != entry.attemptIDs[entry.attempts-1] ||
		!entry.live(now) || !now.Before(entry.claimUntil) ||
		(result.ValidUntil != nil && (!now.Before(*result.ValidUntil) || entry.claimUntil.Before(*result.ValidUntil))) {
		return dborderowner.ErrDenied
	}
	q.remove(entry)
	entry.result <- result
	return nil
}

// remove requires q.mu. The waiter can finish after its result was consumed.
func (q *cnpgIngressWaitQueue) remove(entry *cnpgIngressWait) {
	if _, exists := q.pending[entry]; !exists {
		return
	}
	delete(q.pending, entry)
	for _, id := range entry.attemptIDs[:entry.attempts] {
		delete(q.issued, id)
	}
	if entry.queued != nil {
		q.waiting.Remove(entry.queued)
		entry.queued = nil
	}
}

func (w *cnpgIngressWait) live(now time.Time) bool {
	return w.ctx.Err() == nil && now.Before(w.ticket.Deadline)
}

func resolveCNPGIngressWait(ctx context.Context, ticket cnpgIngressWaitTicket, workload *cnpgWorkloadNetwork,
	migration *nativeJobMigrationNetwork,
) cnpgIngressWaitResult {
	result := cnpgIngressWaitResult{ID: ticket.ID, Code: cnpgIngressWaitDenied}
	now := time.Now()
	if !jwsv1.ValidJTI(ticket.ID) || !now.Before(ticket.Deadline) {
		return result
	}
	var budget time.Duration
	switch {
	case ticket.Intent != nil && ticket.Lease == nil && ticket.Witness == nil && ticket.Intent.valid():
		budget = workloaddelivery.MaxDeploymentPrepareDuration
	case ticket.Intent == nil && ticket.Lease != nil && ticket.Witness != nil &&
		!ticket.Lease.ExpiresAt.Before(ticket.Deadline) && validCNPGIngressWaitMigration(*ticket.Lease, *ticket.Witness):
		budget = workloaddelivery.MaxPrepareDuration
	default:
		return result
	}

	result.Code = cnpgIngressWaitUnavailable
	if ctx == nil || ctx.Err() != nil {
		return result
	}
	ctx, cancel := context.WithDeadline(ctx, earlierCNPGIngressDeadline(ticket.Deadline, now.Add(budget)))
	defer cancel()
	until, _ := ctx.Deadline()

	var err error
	if ticket.Intent != nil {
		if workload == nil {
			return result
		}
		err = workload.awaitIngress(ctx, *ticket.Intent, until)
		if err == nil {
			name := ticket.Intent.name()
			workload.mu.Lock()
			observed := workload.observed[name]
			workload.mu.Unlock()
			until = earlierCNPGIngressDeadline(until, observed.until)
			select {
			case <-workload.stopping:
				return result
			default:
			}
		}
	} else {
		if migration == nil || migration.kube == nil {
			return result
		}
		err = migration.wait(ctx, *ticket.Lease, *ticket.Witness)
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return result
	}
	switch {
	case err == nil:
		result.Code, result.ValidUntil = cnpgIngressWaitOK, &until
	case errors.Is(err, dborderowner.ErrUnavailable), errors.Is(err, workloadfederation.ErrApprovalUnavailable):
		return result
	case migrationNetworkWithdrawal(ctx, err):
		result.Code = cnpgIngressWaitDenied
	}
	return result
}

func validCNPGIngressWaitMigration(lease dbordereffect.CNPGMigrationLeaseRequest, witness workloadfederation.JobMigrationWitness) bool {
	return validCNPGIngressMigration(lease, witness) && lease.MatchesJobWitness(dbordereffect.CNPGMigrationJobWitness{
		Run: witness.Run, Pod: dbordereffect.CNPGMigrationPod{Name: witness.Pod.PodName, UID: witness.Pod.PodUID},
		ServiceAccountUID: witness.ServiceAccountUID, PodAuditID: witness.AuditID, AdmittedTemplateDigest: witness.TemplateDigest,
	})
}

func validCNPGIngressMigration(lease dbordereffect.CNPGMigrationLeaseRequest, witness workloadfederation.JobMigrationWitness) bool {
	job, pod, key := witness.Run, witness.Pod, lease.Key
	account := lease.Job.Address.AccountID
	return lease.Valid() && lease.Job.InstallationID == "iori-mvp" && key.Database.Namespace.Namespace == cnpgNetworkPolicyNamespace &&
		key.Database.Namespace.ClusterID == "iori-kind" && ids.IsValid(account, "acc") &&
		job.Key == lease.Job && job.Gate.Open && job.Gate.Scope.InstallationID == "iori-mvp" &&
		job.Gate.Scope.OwnerID == "native-jobs" && job.Gate.Scope.TargetID == "native-jobs" && job.Gate.Scope.Address == job.Key.Address &&
		job.Slot.ClusterID == "iori-kind" && job.Slot.Namespace == account && jwsv1.ValidJTI(job.Slot.NamespaceUID) &&
		job.JobUID == key.JobUID && pod.PodUID == key.PodUID && workloaddelivery.ValidConfigMapName(pod.PodName) &&
		jwsv1.ValidID(pod.ProfileID) && workloaddelivery.ValidMaterialDigest(pod.LaunchPlanDigest) &&
		workloaddelivery.ValidMaterialDigest(pod.MaterialDigest) && witness.Selection.Valid() &&
		witness.Selection.DecisionID == key.DecisionID && witness.Selection.ApprovalDigest == key.ApprovalDigest &&
		jwsv1.ValidJTI(witness.ServiceAccountUID) && jwsv1.ValidJTI(witness.AuditID) &&
		workloaddelivery.ValidMaterialDigest(witness.SpecDigest) && workloaddelivery.ValidMaterialDigest(witness.ImageDigest) &&
		workloaddelivery.ValidMaterialDigest(witness.TemplateDigest)
}

func earlierCNPGIngressDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

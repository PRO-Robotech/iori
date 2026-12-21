// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

// startJobObservations runs with the existing native proxy. Each claim is
// checked through the same Pod, Job, Vault projection and WAL as Prepare.
func (d *AssignmentCNPGJobMigrationDelivery) startJobObservations(ctx context.Context, native *nativeWorkloadObservation) func() {
	if d.jobObservations == nil {
		return func() {}
	}
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	worker := uuid.NewString()
	go func() {
		defer close(done)
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				attempt, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
				_ = d.reconcileJobObservation(attempt, native, worker)
				cancel()
				timer.Reset(250 * time.Millisecond)
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}

func (d *AssignmentCNPGJobMigrationDelivery) reconcileJobObservation(ctx context.Context, native *nativeWorkloadObservation,
	worker string,
) error {
	authority := d.jobObservations
	pull, pin, err := authority.open(ctx, kindidentity.JobMigrationObservationClaimPath, kindidentity.JobMigrationObservationLimit)
	if err != nil {
		return err
	}
	request, err := kindidentity.ClaimMigrationJobObservation(ctx, pull, worker)
	if err != nil {
		return err
	}
	if request == nil {
		return authority.confirm(ctx, pin)
	}
	ctx, stop := context.WithDeadline(ctx, request.Deadline)
	defer stop()
	if err := authority.confirm(ctx, pin); err != nil {
		return err
	}
	witness, err := d.observeMigrationJob(ctx, native, *request)
	result := kindidentity.JobMigrationObservationResult{
		Nonce: request.Nonce, Worker: worker, ObservedAt: time.Now().UTC().Truncate(time.Microsecond), ValidUntil: request.Deadline,
	}
	switch {
	case ctx.Err() != nil:
		return dborderowner.ErrUnavailable
	case errors.Is(err, workloadfederation.ErrApprovalDenied), errors.Is(err, jobledger.ErrDenied), errors.Is(err, jobledger.ErrStale):
		result.Denied = true
	case err != nil:
		return err
	default:
		result.Witness = &witness
	}
	finish, current, err := authority.open(ctx, kindidentity.JobMigrationObservationCompletePath, kindidentity.JobMigrationObservationLimit)
	if err != nil {
		return err
	}
	if current != pin {
		return dborderowner.ErrUnavailable
	}
	if err := kindidentity.CompleteMigrationJobObservation(ctx, finish, *request, result); err != nil {
		return err
	}
	return authority.confirm(ctx, pin)
}

func (d *AssignmentCNPGJobMigrationDelivery) observeMigrationJob(ctx context.Context, native *nativeWorkloadObservation,
	request kindidentity.JobMigrationObservationRequest,
) (dbordereffect.CNPGMigrationJobWitness, error) {
	var empty dbordereffect.CNPGMigrationJobWitness
	if !request.Valid(time.Now()) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	handoff := request.Handoff
	witness := handoff.Witness
	address := request.Lease.Request.Job.Address
	read, identity, err := native.readJob(ctx, workloadfederation.PodBinding{
		Namespace: address.AccountID, ServiceAccount: address.ApplicationID, ServiceAccountUID: witness.ServiceAccountUID,
		PodName: witness.Pod.PodName, PodUID: witness.Pod.PodUID,
	}, witness.Pod)
	if err != nil {
		return empty, err
	}
	if read.receipt.Run != witness.Run {
		return empty, workloadfederation.ErrApprovalDenied
	}
	observer, err := read.observer(identity)
	if err != nil {
		return empty, err
	}
	defer observer.CloseIdleConnections()

	raw, err := observer.ReadConfirmedMigrationApproval(ctx, handoff, witness.Selection.DecisionID, d.config.ReadPrepare)
	if err != nil {
		return empty, err
	}
	permit, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(witness.Selection, raw)
	if err != nil {
		return empty, workloadfederation.ErrApprovalDenied
	}
	if permit.Approval.Target.Job != request.Job() || !permit.ValidForLease(d.config.ApprovalKey, request.Lease.Request, time.Now()) {
		return empty, workloadfederation.ErrApprovalDenied
	}
	if err := observer.ConfirmMigrationHandoff(ctx, handoff); err != nil {
		return empty, err
	}
	if ctx.Err() != nil || !request.Valid(time.Now()) {
		return empty, dborderowner.ErrUnavailable
	}
	return request.Witness(), nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type cnpgMigrationRoleBroker interface {
	Prepare(context.Context, CNPGMigrationApproval, []byte, CNPGMigrationPod) (CNPGMigrationLeaseKey, error)
	Issue(context.Context, CNPGMigrationLeaseKey, CNPGMigrationApproval, []byte, CNPGMigrationPod, []byte) (CNPGMigrationCredential, error)
	Retire(context.Context, CNPGMigrationLeaseKey) (bool, error)
}

// CNPGMigrationCredentialStager durably reserves one password for the exact
// control journal record. Cleanup irreversibly consumes the same secret path
// even when no password was previously written.
type CNPGMigrationCredentialStager interface {
	Stage(context.Context, CNPGMigrationLeaseRecord) ([]byte, error)
	Destroy(context.Context, CNPGMigrationLeaseRecord) error
}

type CNPGMigrationCoordinator struct {
	broker  cnpgMigrationRoleBroker
	journal CNPGMigrationLeaseJournal
	stage   CNPGMigrationCredentialStager
}

func NewCNPGMigrationCoordinator(broker *CNPGMigrationBroker, journal CNPGMigrationLeaseJournal,
	stage *CNPGMigrationOpenBaoStage,
) (*CNPGMigrationCoordinator, error) {
	if broker == nil || broker.verifier == nil || journal == nil || stage == nil || stage.client == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationCoordinator{broker: broker, journal: journal, stage: stage}, nil
}

// Issue returns the exact Pod's credential only after the durable reservation,
// OpenBao CAS readback, tenant PostgreSQL and control-journal confirmation.
func (c *CNPGMigrationCoordinator) Issue(ctx context.Context, approval CNPGMigrationApproval, signature []byte,
	pod CNPGMigrationPod,
) (_ CNPGMigrationCredential, issueErr error) {
	var empty CNPGMigrationCredential
	if c == nil || c.broker == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, approval.ExpiresAt)
	defer cancel()
	key, err := c.broker.Prepare(ctx, approval, signature, pod)
	if err != nil {
		return empty, err
	}
	request := CNPGMigrationLeaseRequest{Key: key, Job: approval.Target.Job.Key, ExpiresAt: approval.ExpiresAt.UTC().Truncate(time.Microsecond)}
	if !request.Valid() || !time.Now().Before(request.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	reserved, err := c.journal.Reserve(ctx, request)
	if err != nil || ctx.Err() != nil {
		return empty, migrationBrokerError(err)
	}
	if !reserved.Valid() || reserved.Request != request || !reserved.open() {
		return empty, dborderowner.ErrDenied
	}
	defer func() {
		if !errors.Is(issueErr, dborderowner.ErrDenied) {
			return
		}
		// A grant can be revoked after tenant SQL has committed. Preserve
		// uncertain I/O for exact retry, and fence authoritative denials.
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		record, err := c.journal.BeginRevoke(closeCtx, request)
		if err != nil || !record.Valid() || record.Request != request ||
			(record.Phase != CNPGMigrationClosing && record.Phase != CNPGMigrationRetired) {
			issueErr = dborderowner.ErrUnavailable
		}
	}()
	password, err := c.stage.Stage(ctx, reserved)
	defer clear(password)
	if err != nil || ctx.Err() != nil {
		return empty, migrationBrokerError(err)
	}
	if !validMigrationPassword(password) {
		return empty, dborderowner.ErrDenied
	}
	material, err := c.broker.Issue(ctx, key, approval, signature, pod, password)
	if err != nil {
		return empty, err
	}
	login := material.Identity.LoginOID
	if material.Lease != key || login == 0 || !material.Identity.ValidUntil.Equal(request.ExpiresAt) ||
		(reserved.Phase == CNPGMigrationIssued && reserved.LoginOID != login) || material.DSN == "" || len(material.CA) == 0 {
		return empty, dborderowner.ErrDenied
	}
	issued, err := c.journal.ConfirmIssued(ctx, reserved, login)
	if err != nil || ctx.Err() != nil {
		return empty, migrationBrokerError(err)
	}
	version := reserved.Version
	if reserved.Phase == CNPGMigrationReserved {
		version++
	}
	if !issued.Valid() || issued.Request != request || issued.Phase != CNPGMigrationIssued ||
		issued.Version != version || issued.LoginOID != login || !time.Now().Before(request.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	return material, nil
}

func (r CNPGMigrationLeaseRecord) open() bool {
	return (r.Phase == CNPGMigrationReserved || r.Phase == CNPGMigrationIssued) && time.Now().Before(r.Request.ExpiresAt)
}

// Revoke fences control issue first, then disables and drains the tenant
// login and destroys the staged password before advancing the durable phase.
func (c *CNPGMigrationCoordinator) Revoke(ctx context.Context, request CNPGMigrationLeaseRequest) error {
	if c == nil || c.broker == nil || ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if !request.Valid() {
		return dborderowner.ErrDenied
	}
	closed, err := c.journal.BeginRevoke(ctx, request)
	if err != nil || ctx.Err() != nil {
		return migrationBrokerError(err)
	}
	if !closed.Valid() || closed.Request != request {
		return dborderowner.ErrDenied
	}
	switch closed.Phase {
	case CNPGMigrationRetired:
		return nil
	case CNPGMigrationClosing:
	default:
		return dborderowner.ErrDenied
	}
	drained, drainErr := c.broker.Retire(ctx, request.Key)
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	// Closing already authorizes consuming the staged value. Stop retaining
	// it if the tenant is unreachable while its SQL fence is still pending.
	stageErr := c.stage.Destroy(ctx, closed)
	if drainErr != nil || !drained || stageErr != nil || ctx.Err() != nil {
		return migrationBrokerError(errors.Join(drainErr, stageErr))
	}
	return c.journal.FinishRevoke(ctx, closed)
}

// ReconcileRevocations advances a bounded page of closing or expired leases.
// A failed lease remains in the durable journal for the next pass.
func (c *CNPGMigrationCoordinator) ReconcileRevocations(ctx context.Context, limit int) error {
	if c == nil || c.journal == nil || ctx == nil || ctx.Err() != nil || limit < 1 || limit > CNPGMigrationReconcileLimit {
		return dborderowner.ErrInvalid
	}
	requests, err := c.journal.FindRevocable(ctx, limit)
	if err != nil || len(requests) > limit || ctx.Err() != nil {
		return migrationBrokerError(err)
	}
	var result error
	for _, request := range requests {
		if ctx.Err() != nil {
			return errors.Join(result, dborderowner.ErrUnavailable)
		}
		if err := c.Revoke(ctx, request); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

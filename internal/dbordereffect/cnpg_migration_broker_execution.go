// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// ReadCNPGMigrationStagedPassword reads the existing OpenBao version for a
// confirmed live lease. It transfers ownership of the returned bytes and
// must never create or replace a staged password.
type ReadCNPGMigrationStagedPassword func(context.Context, CNPGMigrationLeaseRecord) ([]byte, error)

// CNPGMigrationBrokerExecution runs the tenant SQL effects at the holder of
// the order-specific machine credential. Its results carry no credentials.
type CNPGMigrationBrokerExecution struct {
	broker   *CNPGMigrationBroker
	lease    ReadCNPGMigrationLease
	password ReadCNPGMigrationStagedPassword
}

func NewCNPGMigrationBrokerExecution(broker *CNPGMigrationBroker, lease ReadCNPGMigrationLease,
	password ReadCNPGMigrationStagedPassword,
) (*CNPGMigrationBrokerExecution, error) {
	if broker == nil || broker.verifier == nil || broker.readJob == nil || broker.readTLS == nil || lease == nil || password == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationBrokerExecution{broker: broker, lease: lease, password: password}, nil
}

// DrainCNPGMigrationBroker uses the holder's local machine credentials and
// exact closing lease. It has no staged-password or Job/Pod dependency.
func DrainCNPGMigrationBroker(ctx context.Context, record CNPGMigrationLeaseRecord,
	readCNPGMigrationMachineTLS ReadCNPGMigrationMachineTLS, lease ReadCNPGMigrationLease,
) error {
	if readCNPGMigrationMachineTLS == nil || lease == nil {
		return dborderowner.ErrInvalid
	}
	broker := &CNPGMigrationBroker{readTLS: readCNPGMigrationMachineTLS, connect: pgx.ConnectConfig}
	return (&CNPGMigrationBrokerExecution{broker: broker, lease: lease}).Drain(ctx, record)
}

func (e *CNPGMigrationBrokerExecution) Issue(ctx context.Context, record CNPGMigrationLeaseRecord,
	receipt CNPGMigrationApprovalReceipt, pod CNPGMigrationPod,
) (CNPGMigrationSQLIdentity, error) {
	var empty CNPGMigrationSQLIdentity
	if !record.Valid() || !record.open() {
		return empty, dborderowner.ErrDenied
	}
	if err := e.confirm(ctx, record); err != nil {
		return empty, err
	}
	ctx, cancel := context.WithDeadline(ctx, record.Request.ExpiresAt)
	defer cancel()
	approval := receipt.Approval
	key, err := e.broker.Prepare(ctx, approval, receipt.Signature, pod)
	if err != nil {
		return empty, err
	}
	if record.Request != (CNPGMigrationLeaseRequest{Key: key, Job: approval.Target.Job.Key,
		ExpiresAt: approval.ExpiresAt.UTC().Truncate(time.Microsecond)}) {
		return empty, dborderowner.ErrDenied
	}
	if err := e.confirm(ctx, record); err != nil {
		return empty, err
	}
	password, err := e.password(ctx, record)
	defer clear(password)
	if err != nil || ctx.Err() != nil {
		return empty, migrationBrokerError(err)
	}
	if err := e.confirm(ctx, record); err != nil {
		return empty, err
	}
	result, err := e.broker.issue(ctx, key, approval, receipt.Signature, pod, password, func(ctx context.Context) error {
		return e.confirm(ctx, record)
	})
	if err != nil {
		return empty, err
	}
	identity := result.Identity
	if result.Lease != key || identity.LoginOID == 0 || !identity.ValidUntil.Equal(record.Request.ExpiresAt) ||
		(record.Phase == CNPGMigrationIssued && record.LoginOID != identity.LoginOID) {
		return empty, dborderowner.ErrDenied
	}
	// A concurrent close can follow a committed tenant effect. The caller
	// still has to compare and set its own journal before releasing a login.
	if err := e.confirm(ctx, record); err != nil {
		return empty, err
	}
	return identity, nil
}

// Drain permits the exact closing lease even after the approval or Pod has
// expired. PostgreSQL establishes NOLOGIN and drains the sessions without
// reopening the staged workload password.
func (e *CNPGMigrationBrokerExecution) Drain(ctx context.Context, record CNPGMigrationLeaseRecord) error {
	if !record.Valid() || record.Phase != CNPGMigrationClosing {
		return dborderowner.ErrDenied
	}
	if err := e.confirm(ctx, record); err != nil {
		return err
	}
	drained, err := e.broker.Retire(ctx, record.Request.Key)
	if err != nil || !drained {
		return migrationBrokerError(err)
	}
	return e.confirm(ctx, record)
}

func (e *CNPGMigrationBrokerExecution) confirm(ctx context.Context, expected CNPGMigrationLeaseRecord) error {
	if e == nil || e.lease == nil || ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	current, err := e.lease(ctx, expected.Request)
	if err != nil || ctx.Err() != nil {
		return migrationBrokerError(err)
	}
	if current != expected || !current.Valid() || (current.Phase != CNPGMigrationClosing && !current.open()) {
		return dborderowner.ErrDenied
	}
	return nil
}

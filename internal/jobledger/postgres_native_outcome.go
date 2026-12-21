// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

type NativeJobOutcomeQuery struct {
	Key                  Key
	Pair                 Pair
	ControllerID         string
	DefinitionDigest     string
	ExecutionEvidenceRef string
}

// NativeOutcomePostgres is the API's execute-only Job outcome reader. The
// application role cannot read the Job tables or settle a run.
type NativeOutcomePostgres struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

func OpenNativeOutcomePostgres(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*NativeOutcomePostgres, error) {
	pool, scoped, err := openNativeJobReadPool(ctx, config, wal, store.ContractJobOutcome)
	if err != nil {
		return nil, err
	}
	return &NativeOutcomePostgres{pool: pool, wal: scoped}, nil
}

func openNativeJobReadPool(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority,
	contract store.DatabaseContract) (*pgxpool.Pool, store.WALAuthority, error) {
	if ctx == nil || config == nil || config.ConnConfig == nil || config.ConnConfig.User != contract.Login() ||
		config.ConnConfig.Database != "iori" || wal == nil || config.BeforeConnect != nil || config.AfterConnect != nil ||
		config.ConnConfig.AfterConnect != nil || config.PrepareConn != nil || config.BeforeAcquire != nil ||
		config.AfterRelease != nil || config.BeforeClose != nil {
		return nil, nil, ErrInvalid
	}
	scoped, err := store.RequireDatabaseContract(wal, contract)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	config.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		return store.AuthenticateJournalSession(ctx, conn, contract)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, ErrUnavailable
	}
	return pool, scoped, nil
}

func (p *NativeOutcomePostgres) Close() { p.pool.Close() }

func (p *NativeOutcomePostgres) ReadNativeOutcome(ctx context.Context, q NativeJobOutcomeQuery) (*OutcomeRecord, error) {
	address := q.Key.Address
	_, targetDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	if p == nil || ctx == nil || ctx.Err() != nil || q.Key.InstallationID != "iori-mvp" || !q.Key.valid() ||
		!ids.IsValid(address.AccountID, "acc") || !ids.IsValid(address.ProjectID, "prj") || !ids.IsValid(q.ControllerID, "sva") ||
		q.Pair.Generation != 1 || q.Pair.Revision <= 0 || q.Pair.TargetsDigest != targetDigest ||
		!digestPattern.MatchString(q.DefinitionDigest) || !executionRefPattern.MatchString(q.ExecutionEvidenceRef) {
		return nil, ErrInvalid
	}
	var result *OutcomeRecord
	err := store.WithWALLocalFlush(ctx, p.pool, p.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		first, err := readNativeOutcome(ctx, tx, q)
		if err != nil || first == nil {
			return err == nil, err
		}
		after, err := readNativeOutcome(ctx, tx, q)
		if err != nil || after == nil || after.Ticket != first.Ticket || after.JobUID != first.JobUID || !after.Outcome.equal(first.Outcome) {
			return false, ErrUnavailable
		}
		result = after
		return true, nil
	})
	if err != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func readNativeOutcome(ctx context.Context, tx pgx.Tx, q NativeJobOutcomeQuery) (*OutcomeRecord, error) {
	address := q.Key.Address
	result := &OutcomeRecord{Ticket: Ticket{Key: q.Key, Pair: q.Pair, ControllerID: q.ControllerID, DefinitionDigest: q.DefinitionDigest,
		Scope: Scope{InstallationID: q.Key.InstallationID, OwnerID: "native-jobs", TargetID: "native-jobs", Address: address},
		Slot:  Slot{ClusterID: "iori-kind", Namespace: address.AccountID}}}
	const query = `SELECT job_uid, state, runtime_image_digest, execution_evidence_ref, outcome_ref, completed_at,
		completed_at_submicrosecond, bindings, fence_dispatch_closed, change_digest, image_digest, namespace_uid, object_name,
		run_marker, fence_marker FROM iori_job_outcome_native.read_outcome($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	var remainder int16
	ticket, o := &result.Ticket, &result.Outcome
	err := tx.QueryRow(ctx, query, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
		q.ControllerID, q.Pair.Generation, q.Pair.Revision, q.Pair.TargetsDigest, q.Key.ComponentID, q.Key.RunKey,
		q.DefinitionDigest, q.ExecutionEvidenceRef).Scan(&result.JobUID, &o.State, &o.RuntimeImageDigest, &o.ExecutionEvidenceRef,
		&o.OutcomeRef, &o.CompletedAt, &remainder, &o.Bindings, &o.FenceDispatchClosed, &ticket.ChangeDigest, &ticket.ImageDigest,
		&ticket.Slot.NamespaceUID, &ticket.Slot.Name, &ticket.RunMarker, &ticket.FenceMarker)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || remainder < 0 || remainder > 999 || !ticket.valid() || ticket.Slot.Name != JobName(q.Key) || !jwsv1.ValidJTI(result.JobUID) ||
		!jwsv1.ValidJTI(ticket.Slot.NamespaceUID) || o.ExecutionEvidenceRef != q.ExecutionEvidenceRef {
		return nil, ErrUnavailable
	}
	o.CompletedAt = o.CompletedAt.UTC().Add(time.Duration(remainder))
	canonical, err := o.Canonical()
	if err != nil || !canonical.equal(*o) {
		return nil, ErrUnavailable
	}
	return result, nil
}

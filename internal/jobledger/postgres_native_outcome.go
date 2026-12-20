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

const (
	nativeOutcomeFunction = "iori_job_outcome_native.read_outcome(text,text,text,text,text,bigint,bigint,text,text,text,text,text)"
	nativeOutcomeBody     = "2e66ab364846d169741d81499072a6336b4ee1a9bdbd040cd70d00d380cad8d4"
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
	pool, err := openNativeJobReadPool(ctx, config, wal, nativeOutcomeAccess)
	if err != nil {
		return nil, err
	}
	return &NativeOutcomePostgres{pool: pool, wal: wal}, nil
}

type nativeJobReadAccess struct {
	login, role, schema, function, bodyDigest string
}

var nativeOutcomeAccess = nativeJobReadAccess{"iori_job_outcome_reader", "iori_job_outcome_read_runtime", "iori_job_outcome_native",
	nativeOutcomeFunction, nativeOutcomeBody}

func openNativeJobReadPool(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority, access nativeJobReadAccess) (*pgxpool.Pool, error) {
	if ctx == nil || config == nil || config.ConnConfig == nil || config.ConnConfig.User != access.login ||
		config.ConnConfig.Database != "iori" || wal == nil || config.BeforeConnect != nil || config.AfterConnect != nil ||
		config.ConnConfig.AfterConnect != nil || config.PrepareConn != nil || config.BeforeAcquire != nil ||
		config.AfterRelease != nil || config.BeforeClose != nil {
		return nil, ErrInvalid
	}
	config = config.Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	config.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error { return access.check(ctx, conn) }
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return pool, nil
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
		if err := nativeOutcomeAccess.check(ctx, tx); err != nil {
			return false, err
		}
		first, err := readNativeOutcome(ctx, tx, q)
		if err != nil || first == nil {
			return err == nil, err
		}
		after, err := readNativeOutcome(ctx, tx, q)
		if err != nil || after == nil || after.Ticket != first.Ticket || after.JobUID != first.JobUID || !after.Outcome.equal(first.Outcome) {
			return false, ErrUnavailable
		}
		result = after
		return true, nativeOutcomeAccess.check(ctx, tx)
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

func (a nativeJobReadAccess) check(ctx context.Context, conn jobActivationQueryer) error {
	const query = `WITH members AS (
		SELECT oid, rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
		FROM pg_catalog.pg_roles WHERE pg_catalog.pg_has_role(session_user, oid, 'MEMBER')
	)
	SELECT current_user = session_user AND session_user = $3::name AND NOT role.rolcanlogin
	AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('search_path') = 'pg_catalog, pg_temp'
	AND pg_catalog.pg_has_role(session_user, role.oid, 'USAGE')
	AND NOT EXISTS (SELECT FROM members m WHERE m.rolname NOT IN ($3::name, $4::name)
		OR m.rolsuper OR m.rolbypassrls OR m.rolcreaterole OR m.rolcreatedb OR m.rolreplication)
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.member IN (SELECT oid FROM members) AND m.admin_option)
	AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE')
	AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
	AND NOT pg_catalog.has_schema_privilege(session_user, schema.oid, 'CREATE')
	AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
	AND pg_catalog.has_function_privilege(session_user, fn.oid, 'EXECUTE')
	AND fn.proowner = schema.nspowner AND fn.prokind = 'f' AND fn.prosecdef AND fn.proretset AND fn.provolatile = 's'
	AND fn.proconfig = ARRAY['search_path=pg_catalog, pg_temp']
	AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(fn.prosrc, 'UTF8')), 'hex') = $2
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc AS other JOIN pg_catalog.pg_namespace AS ns ON ns.oid = other.pronamespace
		WHERE pg_catalog.left(ns.nspname, 9) = 'iori_job_'
		AND other.oid <> fn.oid AND pg_catalog.has_function_privilege(session_user, other.oid, 'EXECUTE'))
	AND NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
		WHERE pg_catalog.left(ns.nspname, 9) = 'iori_job_'
		AND rel.relkind IN ('r','p','v','m','f') AND (pg_catalog.has_table_privilege(session_user, rel.oid,
			'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, MAINTAIN')
			OR pg_catalog.has_any_column_privilege(session_user, rel.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
	FROM pg_catalog.pg_namespace schema, pg_catalog.pg_proc fn, pg_catalog.pg_roles role
	WHERE schema.nspname = $5::name AND fn.pronamespace = schema.oid AND fn.oid = pg_catalog.to_regprocedure($1)
	AND role.rolname = $4::name`
	var admitted bool
	if err := conn.QueryRow(ctx, query, a.function, a.bodyDigest, a.login, a.role, a.schema).Scan(&admitted); err != nil || !admitted {
		return ErrDenied
	}
	return ctx.Err()
}

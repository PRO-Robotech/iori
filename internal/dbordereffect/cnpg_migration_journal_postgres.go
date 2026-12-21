// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// CNPGMigrationLeasePostgres persists only the coordinates required to fence
// an approved migration. OpenBao owns the credential and the tenant owns DDL.
type CNPGMigrationLeasePostgres struct {
	pool      *pgxpool.Pool
	authority store.WALAuthority
}

var _ CNPGMigrationLeaseJournal = (*CNPGMigrationLeasePostgres)(nil)

func OpenCNPGMigrationLeasePostgres(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority) (*CNPGMigrationLeasePostgres, error) {
	return openMigrationJournal(ctx, cfg, authority, "iori_job_migration")
}

// CNPGMigrationLeaseReaderPostgres is the independent OpenBao stage issuer's
// view of the journal. Its login has no transition or enumeration privilege.
type CNPGMigrationLeaseReaderPostgres struct {
	journal *CNPGMigrationLeasePostgres
}

func OpenCNPGMigrationLeaseReaderPostgres(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority) (*CNPGMigrationLeaseReaderPostgres, error) {
	j, err := openMigrationJournal(ctx, cfg, authority, "iori_job_migration_reader")
	if err != nil {
		return nil, err
	}
	return &CNPGMigrationLeaseReaderPostgres{journal: j}, nil
}

func (s *CNPGMigrationLeaseReaderPostgres) Close() { s.journal.Close() }

func openMigrationJournal(ctx context.Context, cfg *pgxpool.Config, authority store.WALAuthority, login string) (*CNPGMigrationLeasePostgres, error) {
	if ctx == nil || cfg == nil || cfg.ConnConfig == nil || authority == nil || cfg.ConnConfig.User != login ||
		cfg.ConnConfig.Database != "iori" || cfg.BeforeConnect != nil || cfg.AfterConnect != nil || cfg.ConnConfig.AfterConnect != nil ||
		cfg.PrepareConn != nil || cfg.BeforeAcquire != nil || cfg.AfterRelease != nil || cfg.BeforeClose != nil {
		return nil, dborderowner.ErrUnavailable
	}
	cfg = cfg.Copy()
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if _, err := conn.Exec(ctx, "SET search_path TO pg_catalog, pg_temp"); err != nil {
			return dborderowner.ErrUnavailable
		}
		return checkMigrationJournal(ctx, conn, login)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return &CNPGMigrationLeasePostgres{pool: pool, authority: authority}, nil
}

func (s *CNPGMigrationLeasePostgres) Close() { s.pool.Close() }

// Check new sessions and transactions on reused connections. Grant drift on
// either path must close admission even when no reconnect has occurred.
func checkMigrationJournal(ctx context.Context, conn interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, expected string) error {
	const query = `SELECT current_user=session_user AND current_user=$1::name
        AND current_database()='iori' AND NOT pg_is_in_recovery()
        AND login.rolcanlogin AND NOT writer.rolcanlogin AND NOT reader.rolcanlogin
        AND pg_has_role(login.oid,expected.oid,'USAGE')
        AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member IN (login.oid,writer.oid,reader.oid,owner.oid)
            AND (m.member<>login.oid OR m.roleid<>expected.oid OR m.admin_option))
        AND schema.nspowner=owner.oid AND tab.relowner=owner.oid AND NOT owner.rolcanlogin
        AND tab.relkind='r' AND tab.relpersistence='p' AND NOT tab.relrowsecurity
        AND NOT EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=tab.oid AND NOT t.tgisinternal)
        AND NOT EXISTS (SELECT FROM pg_roles r WHERE r.oid IN (login.oid,writer.oid,reader.oid,owner.oid)
            AND (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication
                 OR has_database_privilege(r.oid,current_database(),'CREATE')))
        AND has_schema_privilege(login.oid,schema.oid,'USAGE')
        AND NOT has_schema_privilege(login.oid,schema.oid,'CREATE')
        AND NOT has_table_privilege(login.oid,tab.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
        AND NOT has_any_column_privilege(login.oid,tab.oid,'SELECT,INSERT,UPDATE,REFERENCES')
        AND has_function_privilege(login.oid,'pg_catalog.pg_control_system()','EXECUTE')
		AND (SELECT count(*)=6 AND bool_and(
            p.proowner=owner.oid AND p.prosecdef AND p.proisstrict AND p.prokind='f'
            AND has_function_privilege(login.oid,p.oid,'EXECUTE')=(acl.allowed=expected.oid)
            AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                            WHERE a.grantee<>owner.oid AND (a.grantee<>acl.allowed OR a.is_grantable))
            AND (CASE p.oid
                WHEN 'iori_job_migration.transition(text,jsonb,bigint,bigint,bigint)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='cc196a2be08a00844ed66b46be301eb21e4cc94e06c432269ee25ef12d7f868f'
                WHEN 'iori_job_migration.revocable(integer)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='dfdc273d25579306af8c54edf37047ea29f3ab350581f13d250c3d866f1151f3'
                WHEN 'iori_job_migration.read_lease(jsonb)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='68250b3b9c2c301c1177f2c5fd0d2a744bfe9abadaa25d0169eadd1baafd5544'
                WHEN 'iori_job_migration.remember_network(jsonb,jsonb,bigint,bigint)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='bbe079a5dbaf415a074376406e5b7f39f9181445b00af040e0cc57b973c06233'
                WHEN 'iori_job_migration.network_intents(uuid,integer)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='7ffd0c1e8287f1e7d07ac2139575390df9efc3d84d161adb4f7c1f922fb9d042'
                WHEN 'iori_job_migration.network_intent(uuid)'::regprocedure THEN
                    p.proconfig=ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
                    AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql') AND p.provolatile='s' AND p.proretset
                    AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='f60ac7ffe43138987ba4c5cd3e646244f689d613c6434a317f1ab3e288c03c8a'
                ELSE false END) IS TRUE)
            FROM pg_proc p CROSS JOIN LATERAL (SELECT CASE WHEN p.oid='iori_job_migration.read_lease(jsonb)'::regprocedure
                            THEN reader.oid ELSE writer.oid END AS allowed) acl WHERE p.pronamespace=schema.oid)
        FROM pg_roles login CROSS JOIN pg_roles writer CROSS JOIN pg_roles reader CROSS JOIN pg_roles owner
        JOIN pg_namespace schema ON schema.nspowner=owner.oid
        JOIN pg_class tab ON tab.relnamespace=schema.oid AND tab.relname='leases'
        CROSS JOIN LATERAL (SELECT CASE WHEN login.rolname='iori_job_migration' THEN writer.oid ELSE reader.oid END AS oid) expected
        WHERE login.rolname=session_user AND writer.rolname='iori_job_migration_runtime'
          AND reader.rolname='iori_job_migration_read' AND owner.rolname='iori_job_migration_owner' AND schema.nspname='iori_job_migration'`
	var ok bool
	if err := conn.QueryRow(ctx, query, expected).Scan(&ok); err != nil || !ok {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (s *CNPGMigrationLeaseReaderPostgres) ReadLease(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	if s == nil || s.journal == nil {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
	}
	return readCNPGMigrationLease(ctx, s.journal.pool, s.journal.authority, q,
		`SELECT lease_version,lease_phase,lease_oid FROM iori_job_migration.read_lease($1)`,
		func(ctx context.Context, tx pgx.Tx) error {
			return checkMigrationJournal(ctx, tx, "iori_job_migration_reader")
		})
}

func readCNPGMigrationLease(ctx context.Context, pool *pgxpool.Pool, authority store.WALAuthority, q CNPGMigrationLeaseRequest,
	query string, check func(context.Context, pgx.Tx) error,
) (CNPGMigrationLeaseRecord, error) {
	var empty CNPGMigrationLeaseRecord
	if pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if !q.Valid() {
		return empty, dborderowner.ErrDenied
	}
	encoded, err := json.Marshal(q)
	if err != nil || len(encoded) >= 16384 {
		return empty, dborderowner.ErrDenied
	}
	var version, oid int64
	var phase string
	err = store.WithWALLocalFlush(ctx, pool, authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if check != nil {
			if err := check(ctx, tx); err != nil {
				return false, err
			}
		}
		err := tx.QueryRow(ctx, query, pgx.QueryExecModeDescribeExec, encoded).Scan(&version, &phase, &oid)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, dborderowner.ErrDenied
		}
		return true, err
	})
	if errors.Is(err, dborderowner.ErrDenied) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || oid < 0 || oid > math.MaxUint32 {
		return empty, dborderowner.ErrUnavailable
	}
	record := CNPGMigrationLeaseRecord{Request: q, Version: version, Phase: CNPGMigrationLeasePhase(phase), LoginOID: uint32(oid)}
	if !record.Valid() {
		return empty, dborderowner.ErrUnavailable
	}
	return record, nil
}

func (s *CNPGMigrationLeasePostgres) Reserve(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	return s.transition(ctx, "reserve", CNPGMigrationLeaseRecord{Request: q}, 0)
}
func (s *CNPGMigrationLeasePostgres) ConfirmIssued(ctx context.Context, r CNPGMigrationLeaseRecord, oid uint32) (CNPGMigrationLeaseRecord, error) {
	return s.confirmIssued(ctx, r, oid, nil)
}

// ConfirmIssuedWithNetworkIntent commits the issued lease and the controller's
// public witness in one WAL-confirmed transaction. The witness contains no
// credential and the first receipt for an exact Job and Pod is retained.
func (s *CNPGMigrationLeasePostgres) ConfirmIssuedWithNetworkIntent(ctx context.Context, r CNPGMigrationLeaseRecord,
	oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	if len(intent) >= 16384 || !json.Valid(intent) {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	return s.confirmIssued(ctx, r, oid, intent)
}

func (s *CNPGMigrationLeasePostgres) confirmIssued(ctx context.Context, r CNPGMigrationLeaseRecord,
	oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	if !r.Valid() || oid == 0 || (r.Phase != CNPGMigrationReserved && r.Phase != CNPGMigrationIssued) ||
		(r.Phase == CNPGMigrationIssued && r.LoginOID != oid) {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	return s.transitionWithNetworkIntent(ctx, "issue", r, oid, intent)
}
func (s *CNPGMigrationLeasePostgres) BeginRevoke(ctx context.Context, q CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	return s.transition(ctx, "close", CNPGMigrationLeaseRecord{Request: q}, 0)
}
func (s *CNPGMigrationLeasePostgres) FinishRevoke(ctx context.Context, r CNPGMigrationLeaseRecord) error {
	if !r.Valid() || r.Phase != CNPGMigrationClosing {
		return dborderowner.ErrDenied
	}
	_, err := s.transition(ctx, "retire", r, 0)
	return err
}

func (s *CNPGMigrationLeasePostgres) transition(ctx context.Context, op string, r CNPGMigrationLeaseRecord, oid uint32) (CNPGMigrationLeaseRecord, error) {
	return s.transitionWithNetworkIntent(ctx, op, r, oid, nil)
}

func (s *CNPGMigrationLeasePostgres) transitionWithNetworkIntent(ctx context.Context, op string,
	r CNPGMigrationLeaseRecord, oid uint32, intent json.RawMessage,
) (CNPGMigrationLeaseRecord, error) {
	var empty CNPGMigrationLeaseRecord
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if !r.Request.Valid() {
		return empty, dborderowner.ErrDenied
	}
	encoded, err := json.Marshal(r.Request)
	if err != nil || len(encoded) >= 16384 {
		return empty, dborderowner.ErrDenied
	}
	var version, loginOID int64
	var phase string
	err = store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := checkMigrationJournal(ctx, tx, "iori_job_migration"); err != nil {
			return false, err
		}
		const call = `SELECT new_version,new_phase,new_oid FROM iori_job_migration.transition($1,$2,$3,$4,$5)`
		err := tx.QueryRow(ctx, call, op, encoded, r.Version, int64(r.LoginOID), int64(oid)).Scan(&version, &phase, &loginOID)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, dborderowner.ErrDenied
		}
		if err != nil || intent == nil {
			return err == nil, err
		}
		if phase != string(CNPGMigrationIssued) || loginOID != int64(oid) {
			return false, dborderowner.ErrDenied
		}
		var saved bool
		if err := tx.QueryRow(ctx, `SELECT iori_job_migration.remember_network($1,$2,$3,$4)`,
			encoded, intent, version, loginOID).Scan(&saved); err != nil {
			return false, err
		}
		if !saved {
			return false, dborderowner.ErrDenied
		}
		return true, nil
	})
	if errors.Is(err, dborderowner.ErrDenied) {
		return empty, dborderowner.ErrDenied
	}
	if err != nil || ctx.Err() != nil || loginOID < 0 || loginOID > math.MaxUint32 {
		return empty, dborderowner.ErrUnavailable
	}
	got := CNPGMigrationLeaseRecord{Request: r.Request, Version: version, Phase: CNPGMigrationLeasePhase(phase), LoginOID: uint32(loginOID)}
	if !got.Valid() {
		return empty, dborderowner.ErrUnavailable
	}
	// A remote WAL confirmation can outlast the remaining login lifetime.
	if (op == "reserve" || op == "issue") && !time.Now().Before(got.Request.ExpiresAt) {
		return empty, dborderowner.ErrDenied
	}
	return got, nil
}

func (s *CNPGMigrationLeasePostgres) FindRevocable(ctx context.Context, limit int) ([]CNPGMigrationLeaseRequest, error) {
	if s == nil || s.pool == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if limit < 1 || limit > CNPGMigrationReconcileLimit {
		return nil, dborderowner.ErrDenied
	}
	result := make([]CNPGMigrationLeaseRequest, 0, limit)
	err := store.WithWALLocalFlush(ctx, s.pool, s.authority, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := checkMigrationJournal(ctx, tx, "iori_job_migration"); err != nil {
			return false, err
		}
		rows, err := tx.Query(ctx, `SELECT * FROM iori_job_migration.revocable($1)`, limit)
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return false, err
			}
			var q CNPGMigrationLeaseRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if len(result) >= limit || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.Valid() {
				return false, dborderowner.ErrUnavailable
			}
			result = append(result, q)
		}
		return true, rows.Err()
	})
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return result, nil
}

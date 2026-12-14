// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package placementseal хранит неизменяемые привязки владельца размещения.
package placementseal

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

var errPlacementStore = errors.New("placement binding store unavailable")

const bindingKey = `installation_id, account_id, project_id, application_id, environment_id, binding_key`

type Binding struct {
	Address     store.Address
	Key, Digest string
}

type Store struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

// Open проверяет каждое соединение с выделенной базой владельца размещения.
func Open(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority) (*Store, error) {
	return open(ctx, db, wal, "")
}

// OpenForDatabase also checks the operator-approved logical database on the
// serving primary. WAL confirmation alone does not identify a logical database.
func OpenForDatabase(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority, expectedDatabase string) (*Store, error) {
	if db == nil || db.ConnConfig == nil || expectedDatabase == "" || db.ConnConfig.Database != expectedDatabase {
		return nil, errPlacementStore
	}
	return open(ctx, db, wal, expectedDatabase)
}

func open(ctx context.Context, db *pgxpool.Config, wal store.WALAuthority, expectedDatabase string) (*Store, error) {
	if db == nil || wal == nil {
		return nil, errPlacementStore
	}
	db = db.Copy()
	if db.ConnConfig.RuntimeParams == nil {
		db.ConnConfig.RuntimeParams = make(map[string]string)
	}
	db.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validate := db.ConnConfig.ValidateConnect
	db.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return err
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	after := db.AfterConnect
	db.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if after != nil {
			if err := after(ctx, conn); err != nil {
				return err
			}
		}
		return checkAdmission(ctx, conn, expectedDatabase)
	}
	pool, err := pgxpool.NewWithConfig(ctx, db)
	if err != nil {
		return nil, errPlacementStore
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errPlacementStore
	}
	return &Store{pool: pool, wal: wal}, nil
}

func (s *Store) Close() { s.pool.Close() }

func checkAdmission(ctx context.Context, conn *pgx.Conn, expectedDatabase string) error {
	const query = `SELECT current_user = session_user AND login.rolcanlogin
		AND NOT runtime.rolcanlogin
		AND pg_catalog.pg_has_role(session_user, runtime.oid, 'USAGE')
		AND bindings.relkind = 'r' AND bindings.relpersistence = 'p' AND NOT bindings.relrowsecurity
		AND EXISTS (
			SELECT FROM pg_catalog.pg_constraint AS pk
			WHERE pk.conrelid = bindings.oid AND pk.contype = 'p' AND NOT pk.condeferrable
			AND pg_catalog.pg_get_constraintdef(pk.oid) = 'PRIMARY KEY (` + bindingKey + `)'
		)
		AND EXISTS (
			SELECT FROM pg_catalog.pg_trigger AS guard
			WHERE guard.tgrelid = bindings.oid AND guard.tgname = 'require_durable_insert' AND guard.tgenabled = 'A'
		)
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('iori_owner', 'iori_runtime', 'iori_resolver', 'pg_database_owner',
					'pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files',
					'pg_execute_server_program')
				OR role.oid IN (database.datdba, schema.nspowner, bindings.relowner)
				OR pg_catalog.has_schema_privilege(role.oid, schema.oid, 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, bindings.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
				OR pg_catalog.has_any_column_privilege(role.oid, bindings.oid, 'UPDATE'))
		)
		AND pg_catalog.has_schema_privilege(session_user, schema.oid, 'USAGE')
		AND pg_catalog.has_table_privilege(session_user, bindings.oid, 'SELECT')
		AND pg_catalog.has_table_privilege(session_user, bindings.oid, 'INSERT')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.current_setting('server_encoding') = 'UTF8'
		AND pg_catalog.current_setting('fsync') = 'on'
		AND pg_catalog.current_setting('full_page_writes') = 'on'
		AND pg_catalog.current_setting('synchronous_commit') IN ('on', 'remote_apply')
	FROM pg_catalog.pg_roles AS login
	CROSS JOIN pg_catalog.pg_roles AS runtime
	CROSS JOIN pg_catalog.pg_database AS database
	CROSS JOIN pg_catalog.pg_class AS bindings
	JOIN pg_catalog.pg_namespace AS schema ON schema.oid = bindings.relnamespace
	WHERE login.rolname = session_user AND runtime.rolname = 'iori_placement_runtime'
		AND database.datname = pg_catalog.current_database()
		AND ($1::text = '' OR database.datname::text = $1::text)
		AND schema.nspname = 'iori_placement' AND bindings.relname = 'bindings'`
	var allowed bool
	if err := conn.QueryRow(ctx, query, expectedDatabase).Scan(&allowed); err != nil || !allowed {
		return errPlacementStore
	}
	return nil
}

// Seal закрепляет весь набор одной транзакцией. Успешный ответ, включая точный
// повтор, требует подтверждения записи WAL на одобренной удалённой реплике.
func (s *Store) Seal(ctx context.Context, installation string, bindings []Binding) error {
	if len(bindings) == 0 {
		return errPlacementStore
	}
	ordered := slices.Clone(bindings)
	slices.SortFunc(ordered, func(a, b Binding) int {
		return cmp.Or(cmp.Compare(a.Address.AccountID, b.Address.AccountID),
			cmp.Compare(a.Address.ProjectID, b.Address.ProjectID),
			cmp.Compare(a.Address.ApplicationID, b.Address.ApplicationID),
			cmp.Compare(a.Address.EnvironmentID, b.Address.EnvironmentID),
			cmp.Compare(a.Key, b.Key))
	})
	err := store.WithWAL(ctx, s.pool, s.wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		for _, binding := range ordered {
			const insert = `INSERT INTO iori_placement.bindings (` + bindingKey + `, binding_digest)
				VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (` + bindingKey + `) DO NOTHING`
			address := binding.Address
			args := []any{installation, address.AccountID, address.ProjectID, address.ApplicationID,
				address.EnvironmentID, binding.Key, binding.Digest}
			inserted, err := tx.Exec(ctx, insert, args...)
			if err != nil {
				return false, err
			}
			if inserted.RowsAffected() != 0 {
				continue
			}
			// В READ COMMITTED следующий запрос видит победившую запись
			// после разрешения конфликта уникальности.
			const lookup = `SELECT binding_digest FROM ONLY iori_placement.bindings
				WHERE installation_id = $1 AND account_id = $2 AND project_id = $3
				AND application_id = $4 AND environment_id = $5 AND binding_key = $6`
			var digest string
			if err := tx.QueryRow(ctx, lookup, args[:6]...).Scan(&digest); err != nil || digest != binding.Digest {
				return false, errPlacementStore
			}
		}
		return true, nil
	})
	if err != nil {
		return errPlacementStore
	}
	return nil
}

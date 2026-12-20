// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// OpenBaoPublicationActivator has only the guarded, paired activation port.
// The assignment writer must never receive administrative generation rights.
type OpenBaoPublicationActivator struct {
	manager OpenBaoBindingLeaseManager
}

func OpenOpenBaoPublicationActivator(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*OpenBaoPublicationActivator, error) {
	registry, err := openRegistry(ctx, config, Config{}, wal, checkPublicationActivator)
	if err != nil {
		return nil, err
	}
	return &OpenBaoPublicationActivator{manager: OpenBaoBindingLeaseManager{registry: registry, publicationOnly: true}}, nil
}

func (a *OpenBaoPublicationActivator) Close() { a.manager.Close() }

func (a *OpenBaoPublicationActivator) ActivateDatabasePublication(ctx context.Context, reader *MetadataReader, key Key,
	signer string, metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFenceRequest, guard OpenBaoPublicationActivationGuard,
) error {
	return a.manager.ActivateDatabasePublication(ctx, reader, key, signer, metadata, data, guard)
}

// Check all memberships, including NOINHERIT roles, on connect and at each
// activation. Even a grant to a newly added lease function must stop writes.
func checkPublicationActivator(ctx context.Context, conn *pgx.Conn) error {
	const query = `SELECT current_user = session_user
		AND session_user = 'iori_db_order_lease_manager'
		AND pg_catalog.pg_has_role(session_user, 'iori_openbao_publication', 'USAGE')
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members AS m
			WHERE m.roleid IN (session_user::regrole, 'iori_openbao_publication'::regrole)
			AND (m.member <> session_user::regrole OR m.admin_option))
		AND pg_catalog.has_schema_privilege(session_user, 'iori_openbao_lease', 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND pg_catalog.has_function_privilege(session_user, target.oid, 'EXECUTE')
		AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_roles AS r WHERE pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
			AND (r.rolname NOT IN (session_user, 'iori_openbao_publication')
				OR r.rolcanlogin <> (r.rolname = session_user)
				OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
				OR pg_catalog.has_schema_privilege(r.oid, 'iori_openbao_lease', 'CREATE, USAGE WITH GRANT OPTION')
				OR pg_catalog.has_function_privilege(r.oid, target.oid, 'EXECUTE WITH GRANT OPTION')
				OR pg_catalog.has_function_privilege(r.oid, 'pg_catalog.pg_control_system()', 'EXECUTE WITH GRANT OPTION')
				OR EXISTS (SELECT FROM pg_catalog.pg_proc AS p
					WHERE p.pronamespace = target.pronamespace AND p.oid <> target.oid
					AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE'))
				OR EXISTS (SELECT FROM pg_catalog.pg_class AS c
					WHERE c.relnamespace = target.pronamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
					AND (pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
						OR pg_catalog.has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))))
		FROM pg_catalog.pg_proc AS target
		WHERE target.oid = 'iori_openbao_lease.activate_publication(uuid,name,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,timestamptz)'::pg_catalog.regprocedure`
	var allowed bool
	if err := conn.QueryRow(ctx, query).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}

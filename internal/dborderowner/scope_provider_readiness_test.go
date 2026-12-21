// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import "testing"

func TestDatabaseOrderScopeProviderReadinessPostgres(t *testing.T) {
	f := newEnrollmentFixture(t)
	installation := enrollmentTestScope(91).InstallationID
	registrar := f.pool(scopeRegistrarLogin)
	wal := new(providerTestWAL)
	check := func(t *testing.T, phase string) {
		t.Helper()
		err := ConfirmScopeProviderReadiness(t.Context(), registrar, wal, installation)
		if phase == "" {
			providerTestError(t, err, nil)
			return
		}
		providerTestError(t, err, ErrUnavailable)
		if err.Error() != ErrUnavailable.Error()+": "+phase {
			t.Fatalf("readiness did not report only its failed phase %q: %v", phase, err)
		}
	}

	const privilegePhase = "check database order provider privileges"
	const installationPhase = "match database order installation"
	check(t, privilegePhase)
	installScopeProviderFixture(f, installation)
	f.logins = append(f.logins, "iori_db_order_scope_provider")

	t.Run("ready before the first assignment", func(t *testing.T) {
		check(t, "")
	})
	t.Run("requires approval and confirmation from the WAL authority", func(t *testing.T) {
		t.Cleanup(func() {
			wal.noApproval.Store(false)
			wal.unavailable.Store(false)
		})
		wal.noApproval.Store(true)
		check(t, "open database order WAL snapshot")
		wal.noApproval.Store(false)
		wal.unavailable.Store(true)
		check(t, "confirm database order WAL snapshot")
		wal.unavailable.Store(false)
		check(t, "")
	})
	t.Run("requires the registrar login", func(t *testing.T) {
		providerTestError(t, ConfirmScopeProviderReadiness(t.Context(), f.pool("iori_scope_fixture_installer"), wal, installation), ErrInvalid)
	})
	t.Run("requires a canonical installation ID", func(t *testing.T) {
		providerTestError(t, ConfirmScopeProviderReadiness(t.Context(), registrar, wal, ""), ErrInvalid)
	})
	var qualificationEnabled bool
	readErr := f.dba.QueryRow(t.Context(), `SELECT qualification_enabled FROM iori_db_order.scope_provider_installation WHERE singleton`).Scan(&qualificationEnabled)
	providerTestError(t, readErr, nil)
	parent := t.Context()
	setInstallation := func(t *testing.T, value string) {
		t.Helper()
		_, err := f.dba.Exec(parent, `INSERT INTO iori_db_order.scope_provider_installation (singleton, installation_id, qualification_enabled)
			VALUES (true, $1, $2) ON CONFLICT (singleton) DO UPDATE SET installation_id = EXCLUDED.installation_id`, value, qualificationEnabled)
		providerTestError(t, err, nil)
	}
	t.Run("requires the bootstrap record", func(t *testing.T) {
		t.Cleanup(func() { setInstallation(t, installation) })
		f.exec(f.dba, `DELETE FROM iori_db_order.scope_provider_installation`)
		check(t, installationPhase)
		if count := f.rows("scope_provider_installation"); count != 0 {
			t.Errorf("readiness recreated the bootstrap record")
		}
	})
	t.Run("requires the exact bootstrap installation", func(t *testing.T) {
		t.Cleanup(func() { setInstallation(t, installation) })
		const otherInstallation = "other-installation"
		setInstallation(t, otherInstallation)
		check(t, installationPhase)
		var recorded string
		err := f.dba.QueryRow(t.Context(), `SELECT installation_id FROM iori_db_order.scope_provider_installation`).Scan(&recorded)
		providerTestError(t, err, nil)
		if recorded != otherInstallation {
			t.Errorf("readiness changed the bootstrap installation to %q", recorded)
		}
	})
	t.Run("installation check requires the registrar session", func(t *testing.T) {
		var matches, installerCanExecute, registrarCanRead bool
		const query = `SELECT iori_db_order.scope_provider_installation_matches($1),
			pg_catalog.has_function_privilege('iori_scope_fixture_installer', 'iori_db_order.scope_provider_installation_matches(text)', 'EXECUTE'),
			pg_catalog.has_table_privilege('iori_db_order_scope_registrar', 'iori_db_order.scope_provider_installation', 'SELECT')`
		err := f.dba.QueryRow(t.Context(), query, installation).Scan(&matches, &installerCanExecute, &registrarCanRead)
		providerTestError(t, err, nil)
		if matches || installerCanExecute || registrarCanRead {
			t.Errorf("installation check permissions expanded: non-registrar matched=%t, installer can execute=%t, registrar can read=%t",
				matches, installerCanExecute, registrarCanRead)
		}
	})

	const registrarGrant = " TO iori_db_order_scope_registrar"
	const registrarRevoke = " FROM iori_db_order_scope_registrar"
	for _, tc := range []struct{ function, phase string }{
		{"allocate_scope_provider_pair(text,text,text,text,text)", privilegePhase},
		{"confirm_scope_provider_pair(text,text,text,text,text,bigint,oid,text,oid,text)", privilegePhase},
		{"scope_provider_installation_matches(text)", privilegePhase},
		{"change_scope_enrollment(boolean,text,text,text,text,text,bigint,oid,text,oid,text,text)", "connect database order registrar"},
	} {
		t.Run(tc.function, func(t *testing.T) {
			execute := "EXECUTE ON FUNCTION iori_db_order." + tc.function
			f.exec(f.dba, "REVOKE "+execute+registrarRevoke)
			t.Cleanup(func() { f.exec(f.dba, "GRANT "+execute+registrarGrant) })
			check(t, tc.phase)
		})
	}

	const authorize = "iori_db_order.authorize_scope(text,text,text,text,text,boolean)"
	const authorizeExecute = "EXECUTE ON FUNCTION " + authorize
	const authorizeAlter = "ALTER FUNCTION " + authorize
	for _, test := range []struct {
		name, change, restore string
	}{
		{
			name:    "reader authorization cannot become a definer",
			change:  "ALTER FUNCTION iori_db_order.authorize_metadata_read(text,text,text,text,text) SECURITY DEFINER",
			restore: "ALTER FUNCTION iori_db_order.authorize_metadata_read(text,text,text,text,text) SECURITY INVOKER",
		},
		{
			name:    "registration lookup cannot be public",
			change:  "GRANT EXECUTE ON FUNCTION iori_db_order.metadata_scope_login(text,text,text,text,text) TO PUBLIC",
			restore: "REVOKE EXECUTE ON FUNCTION iori_db_order.metadata_scope_login(text,text,text,text,text) FROM PUBLIC",
		},
		{
			name:    "reader must not modify orders",
			change:  "GRANT UPDATE (class) ON iori_db_order.orders TO iori_db_order_metadata",
			restore: "REVOKE UPDATE (class) ON iori_db_order.orders FROM iori_db_order_metadata",
		},
		{
			name:    "reader must not see enrollment data",
			change:  "GRANT SELECT (login_name) ON iori_db_order.runtime_scopes TO iori_db_order_metadata",
			restore: "REVOKE SELECT (login_name) ON iori_db_order.runtime_scopes FROM iori_db_order_metadata",
		},
		{
			name:    "reader requires forced row security",
			change:  "ALTER TABLE iori_db_order.orders NO FORCE ROW LEVEL SECURITY",
			restore: "ALTER TABLE iori_db_order.orders FORCE ROW LEVEL SECURITY",
		},
		{
			name:    "reader rejects a permissive public policy",
			change:  "CREATE POLICY extra ON iori_db_order.publications FOR SELECT TO PUBLIC USING (true)",
			restore: "DROP POLICY extra ON iori_db_order.publications",
		},
		{
			name:    "provider cannot create roles",
			change:  "ALTER ROLE iori_db_order_scope_provider NOCREATEROLE",
			restore: "ALTER ROLE iori_db_order_scope_provider CREATEROLE",
		},
		{
			name:    "provider cannot grant reader group",
			change:  "REVOKE ADMIN OPTION FOR iori_db_order_metadata FROM iori_db_order_scope_provider",
			restore: "GRANT iori_db_order_metadata TO iori_db_order_scope_provider WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
		},
		{
			name:    "writer cannot connect",
			change:  "REVOKE CONNECT ON DATABASE iori_scope_enrollment_test FROM iori_db_order_runtime",
			restore: "GRANT CONNECT ON DATABASE iori_scope_enrollment_test TO iori_db_order_runtime",
		},
		{
			name:    "provider cannot access the registration resolver",
			change:  "REVOKE EXECUTE ON FUNCTION iori.locate_environment_registration(text) FROM iori_db_order_scope_provider",
			restore: "GRANT EXECUTE ON FUNCTION iori.locate_environment_registration(text) TO iori_db_order_scope_provider",
		},
		{
			name:    "provider cannot record the role pair",
			change:  "REVOKE INSERT ON iori_db_order.scope_provider_pairs FROM iori_db_order_scope_provider",
			restore: "GRANT INSERT ON iori_db_order.scope_provider_pairs TO iori_db_order_scope_provider",
		},
		{
			name:    "scope authorization signature is missing",
			change:  authorizeAlter + " RENAME TO former_authorize_scope",
			restore: "ALTER FUNCTION iori_db_order.former_authorize_scope(text,text,text,text,text,boolean) RENAME TO authorize_scope",
		},
		{
			name:    "scope authorization runs with definer rights",
			change:  authorizeAlter + " SECURITY DEFINER",
			restore: authorizeAlter + " SECURITY INVOKER",
		},
		{
			name:    "scope authorization has a different search path",
			change:  authorizeAlter + " RESET search_path",
			restore: authorizeAlter + " SET search_path = pg_catalog, pg_temp",
		},
		{
			name:    "writer cannot use the registry schema",
			change:  "REVOKE USAGE ON SCHEMA iori_db_order FROM iori_db_order_runtime",
			restore: "GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_runtime",
		},
		{
			name:    "reader cannot use the registry schema",
			change:  "REVOKE USAGE ON SCHEMA iori_db_order FROM iori_db_order_metadata",
			restore: "GRANT USAGE ON SCHEMA iori_db_order TO iori_db_order_metadata",
		},
		{
			name:    "writer cannot authorize a scope",
			change:  "REVOKE " + authorizeExecute + " FROM iori_db_order_runtime",
			restore: "GRANT " + authorizeExecute + " TO iori_db_order_runtime",
		},
		{
			name:    "reader cannot authorize a scope",
			change:  "REVOKE " + authorizeExecute + " FROM iori_db_order_metadata",
			restore: "GRANT " + authorizeExecute + " TO iori_db_order_metadata",
		},
		{
			name:    "PUBLIC can use the registry schema",
			change:  "GRANT USAGE ON SCHEMA iori_db_order TO PUBLIC",
			restore: "REVOKE USAGE ON SCHEMA iori_db_order FROM PUBLIC",
		},
		{
			name:    "PUBLIC can execute scope authorization",
			change:  "GRANT " + authorizeExecute + " TO PUBLIC",
			restore: "REVOKE " + authorizeExecute + " FROM PUBLIC",
		},
		{
			name:    "registrar can execute scope authorization",
			change:  "GRANT " + authorizeExecute + registrarGrant,
			restore: "REVOKE " + authorizeExecute + registrarRevoke,
		},
		{
			name:    "writer can delegate scope authorization",
			change:  "GRANT " + authorizeExecute + " TO iori_db_order_runtime WITH GRANT OPTION",
			restore: "REVOKE GRANT OPTION FOR " + authorizeExecute + " FROM iori_db_order_runtime",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.exec(f.dba, test.change)
			t.Cleanup(func() { f.exec(f.dba, test.restore) })
			check(t, privilegePhase)
		})
		check(t, "")
	}

	for _, relation := range []string{"scope_provider_pairs", "runtime_scopes", "runtime_scope_retirements"} {
		if count := f.rows(relation); count != 0 {
			t.Errorf("readiness wrote %d rows to %s", count, relation)
		}
	}
	var count int
	err := f.dba.QueryRow(t.Context(), `SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname ~ '^iori_dbo_[wr]_'`).Scan(&count)
	providerTestError(t, err, nil)
	if count != 0 {
		t.Errorf("readiness created %d scoped roles", count)
	}
}

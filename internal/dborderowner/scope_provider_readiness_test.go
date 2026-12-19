// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import "testing"

func TestDatabaseOrderScopeProviderReadinessPostgres(t *testing.T) {
	f := newEnrollmentFixture(t)
	registrar := f.pool(scopeRegistrarLogin)
	wal := new(providerTestWAL)
	check := func(t *testing.T, want error) {
		t.Helper()
		providerTestError(t, ConfirmScopeProviderReadiness(t.Context(), registrar, wal), want)
	}

	check(t, ErrUnavailable)
	installScopeProviderFixture(f, enrollmentTestScope(91).InstallationID)
	f.logins = append(f.logins, "iori_db_order_scope_provider")

	t.Run("ready before the first assignment", func(t *testing.T) {
		check(t, nil)
	})
	t.Run("requires approval and confirmation from the WAL authority", func(t *testing.T) {
		wal.noApproval.Store(true)
		check(t, ErrUnavailable)
		wal.noApproval.Store(false)
		wal.unavailable.Store(true)
		check(t, ErrUnavailable)
		wal.unavailable.Store(false)
		check(t, nil)
	})
	t.Run("requires the registrar login", func(t *testing.T) {
		providerTestError(t, ConfirmScopeProviderReadiness(t.Context(), f.pool("iori_scope_fixture_installer"), wal), ErrInvalid)
	})

	const registrarGrant = " TO iori_db_order_scope_registrar"
	const registrarRevoke = " FROM iori_db_order_scope_registrar"
	for _, fn := range []string{
		"allocate_scope_provider_pair(text,text,text,text,text)",
		"confirm_scope_provider_pair(text,text,text,text,text,bigint,oid,text,oid,text)",
		"change_scope_enrollment(boolean,text,text,text,text,text,bigint,oid,text,oid,text,text)",
	} {
		t.Run(fn, func(t *testing.T) {
			execute := "EXECUTE ON FUNCTION iori_db_order." + fn
			f.exec(f.dba, "REVOKE "+execute+registrarRevoke)
			t.Cleanup(func() { f.exec(f.dba, "GRANT "+execute+registrarGrant) })
			check(t, ErrUnavailable)
		})
	}

	for _, test := range []struct {
		name, change, restore string
	}{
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
	} {
		t.Run(test.name, func(t *testing.T) {
			f.exec(f.dba, test.change)
			t.Cleanup(func() { f.exec(f.dba, test.restore) })
			check(t, ErrUnavailable)
		})
	}

	check(t, nil)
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

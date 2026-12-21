// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// This database is provisioned by Iori's pinned migrator, including native
// FULL publication, before the production server startup functions run here.
func TestIoriPublishedRoleWriterStartup(t *testing.T) {
	dsn := os.Getenv("IORI_TEST_KANAME_RUNTIME_DSN")
	delivery := os.Getenv("IORI_TEST_KANAME_DELIVERY")
	if dsn == "" || delivery == "" {
		t.Fatal("the Iori PostgreSQL fixture must provide its runtime DSN and delivery directory")
	}
	cfg := config.Config{
		AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true},
		Manifests:         config.ManifestsConfig{Dir: delivery, Required: true},
	}
	cfg.Repository.Postgres.URL = dsn
	cfg.Repository.Postgres.SSLMode = "verify-full"
	cfg.Repository.Postgres.MaxConns = 12
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: "kaname_role_writer", MaxConns: 4}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	primary, err := coredb.NewPool(ctx, cfg.DSN())
	require.NoError(t, err, "production primary pool")
	defer primary.Close()
	assertIoriSession(t, ctx, primary, "kaname_runtime")

	require.NoError(t, kanamepg.New(primary, nil).ValidateAuthorityRuntime(ctx), "runtime LOGIN guard")
	require.NoError(t, assertNoRetiredSchema(ctx, primary), "retired schema guard")
	require.NoError(t, assertConnBudgetFits(ctx, primary, cfg.Repository.Postgres.ReplicaBudget), "connection budget guard")
	ctx, profile, err := prepareFullStartupMode(ctx, cfg, primary, slog.New(slog.NewTextHandler(os.Stdout, nil)), true)
	require.NoError(t, err, "production FULL startup profile")
	require.NotNil(t, profile)
	require.NotNil(t, profile.publication, "startup did not select the published FULL profile")
	require.EqualValues(t, 1, profile.publication.snapshot.Revision)

	writer, _, err := prepareRolePolicyPool(ctx, cfg, primary, profile)
	require.NoError(t, err, "production published writer startup")
	require.NotNil(t, writer)
	defer writer.Close()
	assertIoriSession(t, ctx, writer, "kaname_role_writer")
	_, generation, err := profile.publication.writers.resolve(ctx)
	require.NoError(t, err)
	require.NotNil(t, generation.userLabels, "User.Update must be installed on the active generation")
	require.NotNil(t, generation.groupCreation, "Group.Create must be installed on the active generation")
}

func assertIoriSession(t *testing.T, ctx context.Context, pool *pgxpool.Pool, role string) {
	t.Helper()
	var session, current, owner, searchPath, clientDN string
	var tls, restricted, ownerMember, connect, temporary bool
	err := pool.QueryRow(ctx, `
		SELECT session_user, current_user, pg_get_userbyid(d.datdba),
		       current_setting('search_path'), s.ssl, coalesce(s.client_dn, ''),
		       r.rolcanlogin AND NOT (r.rolsuper OR r.rolinherit OR r.rolcreaterole OR
		                            r.rolcreatedb OR r.rolreplication OR r.rolbypassrls),
		       pg_has_role(current_user, d.datdba, 'MEMBER'),
		       has_database_privilege(current_user, d.oid, 'CONNECT'),
		       has_database_privilege(current_user, d.oid, 'TEMPORARY')
		FROM pg_catalog.pg_stat_ssl s
		JOIN pg_catalog.pg_database d ON d.datname = current_database()
		JOIN pg_catalog.pg_roles r ON r.rolname = session_user
		WHERE s.pid = pg_backend_pid()`).Scan(&session, &current, &owner, &searchPath, &tls, &clientDN,
		&restricted, &ownerMember, &connect, &temporary)
	require.NoError(t, err, "database session for %s", role)
	require.Equal(t, role, session)
	require.Equal(t, role, current)
	require.Equal(t, "kaname_migrator", owner)
	require.Equal(t, "kaname,public", strings.ReplaceAll(searchPath, " ", ""))
	require.True(t, tls)
	require.Equal(t, "CN=kaname_runtime", strings.TrimPrefix(clientDN, "/"))
	require.True(t, restricted)
	require.False(t, ownerMember)
	require.True(t, connect)
	require.True(t, temporary)
	t.Logf("session=%s current=%s owner=%s search_path=%s TLS=%t certificate=%s CONNECT=%t TEMP=%t",
		session, current, owner, searchPath, tls, clientDN, connect, temporary)
}

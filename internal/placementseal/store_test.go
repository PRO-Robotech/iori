// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package placementseal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

func TestOpenForDatabaseRejectsAnUnpinnedDSN(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("host=127.0.0.1 dbname=other sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		attempts.Add(1)
		return errors.New("unexpected PostgreSQL connection")
	}
	for _, expected := range []string{"", "approved"} {
		if opened, err := OpenForDatabase(t.Context(), cfg, &fixtureWAL{}, expected); err == nil || opened != nil {
			t.Fatalf("opened a DSN not matching database %q: %v", expected, err)
		}
	}
	if attempts.Load() != 0 {
		t.Fatal("a foreign placement DSN caused a connection attempt")
	}
}

func TestPlacementSealPostgres(t *testing.T) {
	admin, cfg := placementFixture(t)
	ctx := t.Context()
	wal := &fixtureWAL{}
	open := func(t *testing.T) *Store {
		t.Helper()
		cfg := cfg.Copy()
		checkCfg := testpostgres.TraceAdmission(t, cfg)
		repo, err := Open(ctx, cfg, wal)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(repo.Close)
		checkCfg()
		return repo
	}
	base := Binding{
		Address: store.Address{AccountID: "account", ProjectID: "project",
			ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"},
		Key: fixtureDigest("b"), Digest: fixtureDigest("1"),
	}
	seal := func(t *testing.T, repo *Store, installation string, bindings ...Binding) {
		t.Helper()
		if err := repo.Seal(ctx, installation, bindings); err != nil {
			t.Fatal(err)
		}
	}
	count := func(t *testing.T, installation string, want int) {
		t.Helper()
		var got int
		err := admin.QueryRow(ctx, `SELECT count(*) FROM iori_placement.bindings WHERE installation_id = $1`, installation).Scan(&got)
		if err != nil || got != want {
			t.Fatalf("placements = %d, want %d; err = %v", got, want, err)
		}
	}
	t.Run("restart and conflict rolls back the whole candidate", func(t *testing.T) {
		const installation = "restart"
		first := open(t)
		seal(t, first, installation, base)
		first.Close()
		restarted := open(t)
		seal(t, restarted, installation, base)
		newBinding := base
		newBinding.Key = fixtureDigest("a")
		conflict := base
		conflict.Digest = fixtureDigest("2")
		if err := restarted.Seal(ctx, installation, []Binding{conflict, newBinding}); err == nil ||
			strings.Contains(err.Error(), conflict.Digest) || strings.Contains(err.Error(), installation) {
			t.Fatalf("conflicting candidate should fail with a neutral error, got %v", err)
		}
		count(t, installation, 1)
		seal(t, restarted, installation, base, newBinding)
		count(t, installation, 2)
	})
	t.Run("exact retry requires remote confirmation", func(t *testing.T) {
		const installation = "retry"
		repo := open(t)
		seal(t, repo, installation, base)
		before := wal.confirms.Load()
		wal.reject.Store(true)
		err := repo.Seal(ctx, installation, []Binding{base})
		wal.reject.Store(false)
		if err == nil {
			t.Fatal("exact retry succeeded with unavailable WAL confirmation")
		}
		if got := wal.confirms.Load(); got != before+1 {
			t.Fatalf("remote confirmations = %d, want %d", got, before+1)
		}
		seal(t, repo, installation, base)
	})
	t.Run("simultaneous candidates with opposite order", func(t *testing.T) {
		const installation = "concurrent"
		left, right := base, base
		left.Key, right.Key = fixtureDigest("c"), fixtureDigest("d")
		otherLeft, otherRight := left, right
		otherLeft.Digest, otherRight.Digest = fixtureDigest("2"), fixtureDigest("2")
		first, second := open(t), open(t)
		start, results := make(chan struct{}), make(chan error, 2)
		go func() {
			<-start
			results <- first.Seal(ctx, installation, []Binding{left, right})
		}()
		go func() {
			<-start
			results <- second.Seal(ctx, installation, []Binding{otherRight, otherLeft})
		}()
		close(start)
		leftErr, rightErr := <-results, <-results
		if (leftErr == nil) == (rightErr == nil) {
			t.Fatalf("wanted one winner and one conflict, got %v and %v", leftErr, rightErr)
		}
		count(t, installation, 2)
		var digests int
		err := admin.QueryRow(ctx, `SELECT count(DISTINCT binding_digest) FROM iori_placement.bindings
			WHERE installation_id = $1`, installation).Scan(&digests)
		if err != nil || digests != 1 {
			t.Fatalf("expected one candidate digest, got %d; err = %v", digests, err)
		}
	})
	t.Run("noncanonical digest is refused", func(t *testing.T) {
		const installation = "noncanonical"
		repo := open(t)
		bad := base
		bad.Digest = fixtureDigest("A")
		if err := repo.Seal(ctx, installation, []Binding{bad}); err == nil {
			t.Fatal("accepted an uppercase digest")
		}
		count(t, installation, 0)
		seal(t, repo, installation, base)
	})
	t.Run("append-only grants and login admission", func(t *testing.T) {
		runtime, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.Close()
		for _, stmt := range []string{
			`UPDATE iori_placement.bindings SET binding_digest = binding_digest`,
			`DELETE FROM iori_placement.bindings`,
			`TRUNCATE iori_placement.bindings`,
			`CREATE TABLE iori_placement.unexpected (id integer)`,
		} {
			if _, err := runtime.Exec(ctx, stmt); err == nil {
				t.Fatalf("runtime accepted %q", stmt)
			}
		}
		adminConfig := admin.Config()
		if repo, err := Open(ctx, adminConfig, wal); err == nil {
			repo.Close()
			t.Fatal("admitted privileged session")
		}
		fixtureExec(t, admin, `GRANT UPDATE (binding_digest) ON iori_placement.bindings TO iori_placement_runtime`)
		if repo, err := Open(ctx, cfg, wal); err == nil {
			repo.Close()
			t.Fatal("admitted a runtime with column UPDATE")
		}
	})
}

func fixtureDigest(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

type fixtureWAL struct {
	confirms atomic.Uint64
	reject   atomic.Bool
}

func (a *fixtureWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, errors.New("unexpected placement fixture")
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "placement-fixture"}, nil
}

func (a *fixtureWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	a.confirms.Add(1)
	if a.reject.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("fixture WAL confirmation unavailable")
	}
	return nil
}

func placementFixture(t *testing.T) (*pgxpool.Pool, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const admin, runtime, database = "iori_dl01_admin", "iori_placement_test_login", "iori_placement_test"
	parse := func(role, db string) *pgxpool.Config {
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, role, db))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	connect := func(db string) *pgxpool.Pool {
		pool, err := pgxpool.NewWithConfig(t.Context(), parse(admin, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect("postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	fixtureExec(t, cluster, `DO $group$
		BEGIN
			PERFORM pg_advisory_xact_lock(20261205160000);
			IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_placement_runtime') THEN
				CREATE ROLE iori_placement_runtime NOLOGIN;
			END IF;
		END
	$group$`)
	fixtureExec(t, cluster, "CREATE ROLE "+runtime+" LOGIN IN ROLE iori_placement_runtime")
	fixtureExec(t, cluster, "CREATE DATABASE "+database)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, stmt := range []string{"DROP DATABASE " + database, "DROP ROLE " + runtime} {
			if _, err := cluster.Exec(ctx, stmt); err != nil {
				t.Error(err)
			}
		}
	})
	owner := connect(database)
	migration, err := os.ReadFile("../../deploy/postgresql/20261205160000_placement_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	fixtureExec(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	fixtureExec(t, owner, string(migration), pgx.QueryExecModeSimpleProtocol)
	fixtureExec(t, owner, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_placement_runtime")
	return owner, parse(runtime, database)
}

func fixtureExec(t *testing.T, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

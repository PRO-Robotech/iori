// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type environmentReadWALFixture struct {
	checkSession func(context.Context) error
	confirmErr   error
}

func (w environmentReadWALFixture) Open(ctx context.Context, primary Primary) (WALApproval, error) {
	if err := w.checkSession(ctx); err != nil {
		return WALApproval{}, err
	}
	return WALApproval{Generation: 1, Primary: primary, Standby: "fixture"}, nil
}

func (w environmentReadWALFixture) Confirm(ctx context.Context, approval WALApproval, boundary WALBoundary) error {
	if approval.Generation != 1 || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return errors.New("read confirmation lost its primary approval or WAL boundary")
	}
	if err := w.checkSession(ctx); err != nil {
		return err
	}
	return w.confirmErr
}

func TestReadEnvironmentReleasesSQLDuringWALApproval(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_read_wal_runtime", "iori_read_wal_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_read_wal_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_read_wal_runtime`); err != nil {
			t.Errorf("remove read fixture role: %v", err)
		}
	})
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_read_wal_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_read_wal_test`); err != nil {
			t.Errorf("remove read fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, admin, `INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
		VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1)`)
	reservationFixtureExec(t, cluster, `GRANT iori_runtime TO iori_read_wal_runtime`)
	config := reservationFixturePool(t, socket, runtimeRole, database).Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	checkSession := func(ctx context.Context) error {
		if pool.Stat().AcquiredConns() != 0 {
			return errors.New("environment read held the serving SQL connection during the WAL call")
		}
		var probe int
		return pool.QueryRow(ctx, `SELECT 1`).Scan(&probe)
	}
	address := Address{AccountID: "fixture-account", ProjectID: "legacy-project", ApplicationID: "legacy-app", EnvironmentID: "legacy-environment"}
	for _, test := range []struct {
		name       string
		confirmErr error
	}{
		{name: "approved read returns the exact snapshot"},
		{name: "remote refusal discards the captured snapshot", confirmErr: errors.New("WAL approval closed")},
	} {
		t.Run(test.name, func(t *testing.T) {
			repo, err := New(pool, environmentReadWALFixture{checkSession: checkSession, confirmErr: test.confirmErr})
			if err != nil {
				t.Fatal(err)
			}
			env, snapshot, err := repo.ReadEnvironment(t.Context(), address)
			if test.confirmErr != nil {
				if !errors.Is(err, ErrWALAuthorityUnavailable) || !errors.Is(err, test.confirmErr) || env.Address != (Address{}) || snapshot != nil {
					t.Fatalf("read escaped the WAL refusal: environment=%+v, snapshot=%v, error=%v", env.Address, snapshot, err)
				}
				return
			}
			if err != nil || env.Address != address || !env.Confirmed || snapshot == nil || snapshot.Revision != 1 {
				t.Fatalf("read did not return the approved environment and revision: environment=%+v, snapshot=%v, error=%v", env.Address, snapshot, err)
			}
		})
	}
	t.Run("metadata read does not access spec tables", func(t *testing.T) {
		reservationFixtureExec(t, admin, `REVOKE SELECT ON iori.spec_revisions, iori.spec_heads FROM iori_runtime`)
		repo, err := New(pool, environmentReadWALFixture{checkSession: checkSession})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := repo.ReadEnvironment(t.Context(), address); err == nil {
			t.Fatal("fixture did not restrict access to the saved spec")
		}
		env, err := repo.ReadEnvironmentMetadata(t.Context(), address)
		if err != nil || env.Address != address || env.Name != "legacy-environment" || !env.Confirmed || env.CreatedAt.IsZero() {
			t.Fatalf("metadata read depended on spec access: environment=%+v error=%v", env, err)
		}
		wrongScope := address
		wrongScope.AccountID = "different-account"
		if env, err := repo.ReadEnvironmentMetadata(t.Context(), wrongScope); !errors.Is(err, ErrNotFound) || env.Address != (Address{}) {
			t.Fatalf("metadata read escaped its scope: environment=%+v error=%v", env, err)
		}
	})
	t.Run("metadata read requires WAL confirmation", func(t *testing.T) {
		refused := errors.New("WAL approval closed")
		repo, err := New(pool, environmentReadWALFixture{checkSession: checkSession, confirmErr: refused})
		if err != nil {
			t.Fatal(err)
		}
		env, err := repo.ReadEnvironmentMetadata(t.Context(), address)
		if !errors.Is(err, ErrWALAuthorityUnavailable) || !errors.Is(err, refused) || env.Address != (Address{}) || env.Name != "" {
			t.Fatalf("metadata read escaped the WAL refusal: environment=%+v error=%v", env, err)
		}
	})
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestPostgresJobActivationUsesExactExecuteOnlyRole(t *testing.T) {
	const activationFile = "20261220060000_kind_job_activation.sql"
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires an isolated PostgreSQL 18 fixture")
	}
	ctx := t.Context()
	parse := func(login, database string) *pgxpool.Config {
		t.Helper()
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, login, database))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	cluster, err := pgx.ConnectConfig(ctx, parse("iori_dl01_admin", "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cluster.Close(context.Background()) })
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatal("the activation test requires its isolated Unix-socket PostgreSQL 18 fixture")
	}
	for _, query := range []string{
		`CREATE ROLE iori_job_ledger_runtime NOLOGIN`,
		`CREATE ROLE iori_job_activation_runtime NOLOGIN`,
		`CREATE ROLE iori_job_activation LOGIN IN ROLE iori_job_activation_runtime`,
		`CREATE DATABASE iori`,
	} {
		if _, err := cluster.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, query := range []string{`DROP DATABASE iori`, `DROP ROLE iori_job_activation`,
			`DROP ROLE iori_job_activation_runtime`, `DROP ROLE iori_job_ledger_runtime`} {
			if _, err := cluster.Exec(context.Background(), query); err != nil {
				t.Error(err)
			}
		}
	})
	admin, err := pgx.ConnectConfig(ctx, parse("iori_dl01_admin", "iori").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	for _, name := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql",
		"20261213020000_job_fence_dispatch.sql", "20261213030000_job_pod_attempts.sql", activationFile} {
		path := "../../deploy/postgresql/" + name
		if override := os.Getenv("IORI_TEST_JOB_ACTIVATION_SQL"); name == activationFile && override != "" {
			path = override
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, string(raw), pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("install %s: %v", name, err)
		}
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_activation_runtime`); err != nil {
		t.Fatal(err)
	}
	config := parse(activationLogin, "iori")
	wal := new(postgresJobLedgerWAL)
	publisher, err := OpenJobActivationPostgres(ctx, config, wal, new(kubeobserve.NativeJobAdmissionCoverage), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(publisher.Close)
	write := func() string {
		t.Helper()
		var result string
		err := store.WithWAL(ctx, publisher.pool, wal, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			if err := checkJobActivationPostgres(ctx, tx); err != nil {
				return false, err
			}
			return true, tx.QueryRow(ctx, `SELECT iori_job_ledger.activate_job_pod_admission(
				'iori-mvp','iori-kind','acc0123456789abcdefg','10000000-0000-4000-8000-000000000001',
				$1,'system:serviceaccount:kube-system:job-controller','10000000-0000-4000-8000-000000000002')::text`,
				postgresJobTestDigest("d")).Scan(&result)
		})
		if err != nil || result == "" {
			t.Fatalf("activation was not WAL-confirmed: %v", err)
		}
		return result
	}
	if first, again := write(), write(); first != again || wal.confirmed.Load() != 2 {
		t.Fatal("exact activation replay did not preserve the receipt and reconfirm WAL")
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON iori_job_ledger.pod_admission_activations TO iori_job_activation_runtime`); err != nil {
		t.Fatal(err)
	}
	if err := checkJobActivationPostgres(ctx, publisher.pool); !errors.Is(err, ErrDenied) {
		t.Fatalf("existing activation connection accepted SQL read escalation: %v", err)
	}
}

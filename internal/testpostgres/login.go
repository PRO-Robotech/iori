// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testpostgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// LockLogin serializes isolated fixtures using the same cluster-wide role.
// Hold the lock on a dedicated connection until the role has been dropped.
func LockLogin(t testing.TB, config *pgx.ConnConfig, login string) {
	t.Helper()
	if config == nil || !strings.HasPrefix(login, "iori_") || !strings.HasPrefix(config.Host, "/") {
		t.Fatal("isolated PostgreSQL socket and fixture login required")
	}
	cfg := config.Copy()
	cfg.Database = "postgres"
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		end, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := conn.Close(end); err != nil {
			t.Error(err)
		}
	})
	var isolated bool
	if err := conn.QueryRow(ctx, `SELECT current_setting('cluster_name')='iori-dl01' AND inet_server_addr() IS NULL AND current_user='iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("expected isolated fixture on local socket: %v", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock(20261204,pg_catalog.hashtext($1))`, login); err != nil {
		t.Fatal(err)
	}
}

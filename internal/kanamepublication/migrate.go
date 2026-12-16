// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kanamepublication completes the first Kaname catalog publication
// from the pinned binaries and public, UID-bound installation inputs.
package kanamepublication

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"time"

	"github.com/PRO-Robotech/iori/internal/migratecmd"
)

// RunMigration starts the original Kaname migrator once per sidecar start.
// Readiness is local to this process, so a restart cannot inherit success.
func RunMigration(ctx context.Context) error {
	const dsn = "postgres://kaname_migrator@kaname-postgres-rw.prt-kaname.svc:5432/kaname?sslmode=verify-full&sslrootcert=/etc/kaname/postgres-ca/ca.crt&sslcert=/etc/kaname/postgres-tls/migrator/tls.crt&sslkey=/etc/kaname/postgres-tls/migrator/tls.key"
	if os.Getenv("MIGRATOR_DSN") != dsn {
		return errors.New("expected the Kaname migration mTLS profile")
	}
	if err := runMigration(ctx, dsn); err != nil {
		return err
	}
	return migratecmd.ServeReadiness(ctx)
}

func runMigration(parent context.Context, dsn string) error {
	ctx, cancel := context.WithTimeout(parent, 9*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/kaname-migrator", "up")
	cmd.Env = []string{"MIGRATOR_DSN=" + dsn}
	if err := cmd.Run(); err != nil {
		return errors.New("Kaname PostgreSQL migration failed")
	}
	return ctx.Err()
}

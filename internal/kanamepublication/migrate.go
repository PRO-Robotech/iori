// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kanamepublication completes the first Kaname catalog publication
// from the pinned binaries and public, UID-bound installation inputs.
package kanamepublication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/PRO-Robotech/corelib/dbready"

	"github.com/PRO-Robotech/iori/internal/migratecmd"
)

const migrationTimeout = 9 * time.Minute

// RunMigration starts the original Kaname migrator once per sidecar start.
// Readiness is local to this process, so a restart cannot inherit success.
func RunMigration(ctx context.Context) error {
	if os.Getenv("MIGRATOR_DSN") != catalogMigratorDSN {
		return errors.New("expected the Kaname migration mTLS profile")
	}
	if err := runMigration(ctx); err != nil {
		return err
	}
	return migratecmd.ServeReadiness(ctx)
}

func runMigration(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, migrationTimeout)
	defer cancel()
	cfg, err := databaseOpenConfig(databaseCADir, databaseCertDir)
	if err != nil {
		return err
	}
	return migrateAfterDatabaseReady(ctx, func(ctx context.Context) migrationDatabaseIssue {
		return probeMigrationConnection(ctx, cfg)
	}, func(ctx context.Context) error {
		return catalogRunMigrator(ctx, []string{"up"}, []string{"MIGRATOR_DSN=" + catalogMigratorDSN}, io.Discard)
	}, os.Stderr, databaseRetry)
}

func migrateAfterDatabaseReady(ctx context.Context, probe func(context.Context) migrationDatabaseIssue,
	migrate func(context.Context) error, diagnostics io.Writer, retry time.Duration,
) error {
	readyCtx, cancel := context.WithTimeout(ctx, dbready.DefaultMaxElapsed)
	started := time.Now()
	fmt.Fprintf(diagnostics, "Checking Kaname PostgreSQL readiness timeout=%s\n", dbready.DefaultMaxElapsed)
	attempts, err := waitMigrationDatabase(readyCtx, probe, diagnostics, retry)
	cancel()
	if err != nil {
		return fmt.Errorf("%w (elapsed=%s)", err, time.Since(started).Round(time.Millisecond))
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("Kaname PostgreSQL migration stopped before launch (%s)", err)
	}
	fmt.Fprintf(diagnostics, "Kaname PostgreSQL ready attempts=%d elapsed=%s\n", attempts, time.Since(started).Round(time.Millisecond))

	// Only the read-only probe is retried. A nonzero child result may follow
	// committed Goose migrations and always ends this sidecar invocation.
	started = time.Now()
	fmt.Fprintln(diagnostics, "Starting Kaname PostgreSQL migration")
	err = migrate(ctx)
	elapsed := time.Since(started).Round(time.Millisecond)
	if ctx.Err() != nil {
		return fmt.Errorf("Kaname PostgreSQL migration stopped (%s elapsed=%s)", ctx.Err(), elapsed)
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ProcessState != nil {
			switch exit.ExitCode() {
			case -1:
				return fmt.Errorf("Kaname PostgreSQL migrator terminated by a signal (elapsed=%s)", elapsed)
			case 75:
				return fmt.Errorf("Kaname PostgreSQL migrator reported the database unavailable (exit=75 elapsed=%s)", elapsed)
			default:
				return fmt.Errorf("Kaname PostgreSQL migrator failed (exit=%d elapsed=%s)", exit.ExitCode(), elapsed)
			}
		}
		return fmt.Errorf("could not run the Kaname PostgreSQL migrator (elapsed=%s)", elapsed)
	}
	fmt.Fprintf(diagnostics, "Kaname PostgreSQL migrations applied elapsed=%s\n", elapsed)
	return nil
}

func waitMigrationDatabase(ctx context.Context, probe func(context.Context) migrationDatabaseIssue, diagnostics io.Writer,
	retry time.Duration,
) (int, error) {
	var last migrationDatabaseIssue
	attempts := 0
	for ctx.Err() == nil {
		attemptCtx, cancel := context.WithTimeout(ctx, databaseIOTimeout)
		issue := probe(attemptCtx)
		cancel()
		attempts++
		if issue == (migrationDatabaseIssue{}) && ctx.Err() == nil {
			return attempts, nil
		}
		if issue != (migrationDatabaseIssue{}) {
			if ctx.Err() != nil {
				last = issue
				break
			}
			if !issue.retry {
				return attempts, fmt.Errorf("Kaname PostgreSQL readiness rejected on attempt %d (%s)", attempts, issue)
			}
			if issue != last {
				fmt.Fprintf(diagnostics, "Waiting for Kaname PostgreSQL attempt=%d %s\n", attempts, issue)
				last = issue
			}
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	if last != (migrationDatabaseIssue{}) {
		return attempts, fmt.Errorf("Kaname PostgreSQL readiness ended after %d attempts (%s, last %s)", attempts, ctx.Err(), last)
	}
	return attempts, fmt.Errorf("Kaname PostgreSQL readiness ended after %d attempts (%s)", attempts, ctx.Err())
}

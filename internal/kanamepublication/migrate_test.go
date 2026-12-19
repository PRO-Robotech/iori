// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestMigrationRejectsUnexpectedDSN(t *testing.T) {
	const dsn = "postgres://fixture:don't-print@localhost/hostile"
	t.Setenv("MIGRATOR_DSN", dsn)
	if err := RunMigration(t.Context()); err == nil || err.Error() != "expected the Kaname migration mTLS profile" {
		t.Fatalf("unexpected profile validation: %v", err)
	}
}

func TestMigrationWaitsForDatabaseBeforeRunningOnce(t *testing.T) {
	calls, runs := 0, 0
	var diagnostics bytes.Buffer
	probe := func(ctx context.Context) migrationDatabaseIssue {
		calls++
		if _, bounded := ctx.Deadline(); !bounded {
			t.Fatal("unbounded database probe")
		}
		if calls <= 2 {
			return migrationDatabaseFailure("connect", &pgconn.PgError{
				Code: "57P03", Message: "private startup message",
			})
		}
		return migrationDatabaseIssue{}
	}
	migrate := func(context.Context) error {
		runs++
		if calls != 3 {
			t.Fatal("migrator reached PostgreSQL before the witness")
		}
		return nil
	}
	err := migrateAfterDatabaseReady(t.Context(), probe, migrate, &diagnostics, time.Millisecond)
	if err != nil || runs != 1 || calls != 3 {
		t.Fatalf("calls=%d runs=%d error=%v", calls, runs, err)
	}
	const waiting = "Waiting for Kaname PostgreSQL attempt=1 phase=connect reason=unavailable SQLSTATE=57P03"
	trace := diagnostics.String()
	if strings.Count(trace, "Waiting for Kaname PostgreSQL") != 1 ||
		!strings.Contains(trace, waiting) || !strings.Contains(trace, "ready attempts=3") ||
		!strings.Contains(trace, "migrations applied") || strings.Contains(trace, "private startup message") {
		t.Fatalf("unexpected migration diagnostics %q", trace)
	}
}

func TestMigrationDoesNotRunAfterPreflightFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail error
		want string
	}{
		{"authentication", &pgconn.PgError{Code: "28000", Message: "private certificate details"}, "reason=rejected SQLSTATE=28000"},
		{"database missing", &pgconn.PgError{Code: "3D000", Message: "private DSN"}, "reason=rejected SQLSTATE=3D000"},
		{"TLS validation", &tls.CertificateVerificationError{Err: errors.New("private certificate details")}, "reason=tls_verification"},
		{"TLS peer rejection", &net.OpError{Op: "remote error", Err: errors.New("private TLS failure")}, "reason=tls_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := migrateAfterDatabaseReady(t.Context(), func(context.Context) migrationDatabaseIssue {
				calls++
				return migrationDatabaseFailure("connect", tc.fail)
			}, func(context.Context) error {
				t.Fatal("started the migrator after rejecting the PostgreSQL profile")
				return nil
			}, io.Discard, time.Millisecond)
			if calls != 1 || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("calls=%d error=%v", calls, err)
			}
		})
	}
}

func TestMigrationCancellationDoesNotStartChild(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := migrateAfterDatabaseReady(ctx, func(context.Context) migrationDatabaseIssue {
		cancel()
		return migrationDatabaseFailure("connect", &pgconn.PgError{Code: "57P03"})
	}, func(context.Context) error {
		t.Fatal("started the migrator after cancellation")
		return nil
	}, io.Discard, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "context canceled") || !strings.Contains(err.Error(), "SQLSTATE=57P03") {
		t.Fatalf("unexpected cancellation diagnostic %v", err)
	}
}

const migratorFixture = "IORI_TEST_MIGRATOR_EXIT"

func TestMigrationChildExitFixture(t *testing.T) {
	code := os.Getenv(migratorFixture)
	if code == "" {
		return
	}
	fmt.Fprintln(os.Stdout, "postgres://sensitive-host/sensitive-database")
	fmt.Fprintln(os.Stderr, "private SQL and key material")
	switch code {
	case "75":
		os.Exit(75)
	case "1":
		os.Exit(1)
	}
}

func TestMigrationChildFailureIsNotReplayed(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{"75", "reported the database unavailable (exit=75"},
		{"1", "migrator failed (exit=1"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			calls, runs := 0, 0
			var diagnostics bytes.Buffer
			err := migrateAfterDatabaseReady(t.Context(), func(context.Context) migrationDatabaseIssue {
				calls++
				return migrationDatabaseIssue{}
			}, func(ctx context.Context) error {
				runs++
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMigrationChildExitFixture$")
				cmd.Env = []string{migratorFixture + "=" + tc.code}
				return cmd.Run()
			}, &diagnostics, time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), tc.want) || calls != 1 || runs != 1 {
				t.Fatalf("calls=%d runs=%d error=%v", calls, runs, err)
			}
			output := diagnostics.String() + err.Error()
			if strings.Contains(output, "private") || strings.Contains(output, "postgres://") || strings.Contains(output, "migrations applied") {
				t.Fatalf("unexpected migration diagnostics %q", output)
			}
		})
	}
}

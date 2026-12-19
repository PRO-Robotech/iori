// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPlanStoreStartupRecoversAfterDelayedDatabaseAccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		attempts := 0
		start := time.Now()
		ping := func(attempt context.Context) error {
			attempts++
			switch attempts {
			case 1:
				return &net.DNSError{Err: "no such host", IsNotFound: true}
			case 2:
				// A closed ingress policy can silently drop the connection.
				<-attempt.Done()
				return attempt.Err()
			case 3:
				return &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			case 4:
				return &pgconn.PgError{Code: "57P03"}
			default:
				return nil
			}
		}
		if err := pingPlanPool(ctx, ping, 3*time.Second); err != nil || attempts != 5 || time.Since(start) != 5*time.Second {
			t.Fatalf("plan store startup took %s and %d attempts: %v", time.Since(start), attempts, err)
		}
	})
}

func TestPlanStoreStartupStopsOnPersistentErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"certificate", x509.HostnameError{Certificate: &x509.Certificate{}}},
		{"authentication", &pgconn.PgError{Code: "28P01"}},
		{"permissions", errPlanStore},
		{"missing contract", pgx.ErrNoRows},
		{"invalid DNS response", &net.DNSError{Err: "invalid DNS response"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				start := time.Now()
				err := pingPlanPool(ctx, func(context.Context) error { return tc.err }, time.Second)
				if !errors.Is(err, tc.err) || time.Since(start) != 0 {
					t.Fatalf("permanent error took %s: %v", time.Since(start), err)
				}
			})
		})
	}
}

func TestPlanStoreStartupHonorsDeadlineAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		ping := func(attempt context.Context) error {
			<-attempt.Done()
			return attempt.Err()
		}
		start := time.Now()
		if err := pingPlanPool(ctx, ping, 3*time.Second); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("startup deadline returned after %s: %v", time.Since(start), err)
		}

		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		start = time.Now()
		err := pingPlanPool(ctx, func(context.Context) error {
			stop()
			return syscall.ECONNRESET
		}, 3*time.Second)
		if !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("canceled startup returned after %s: %v", time.Since(start), err)
		}
	})
}

func TestPlanStoreStartupBoundsMissingPostgresDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const startupTimeout = 1100 * time.Millisecond
		ctx, cancel := context.WithTimeout(t.Context(), startupTimeout)
		defer cancel()
		attempts := 0
		start := time.Now()
		err := pingPlanPool(ctx, func(context.Context) error {
			attempts++
			return &net.DNSError{Err: "no such host", IsNotFound: true}
		}, time.Second)
		if !errors.Is(err, context.DeadlineExceeded) || attempts != 3 || time.Since(start) != startupTimeout {
			t.Fatalf("missing PostgreSQL DNS returned after %s and %d attempts: %v", time.Since(start), attempts, err)
		}
	})
}

func TestPlanStoreStartupDoesNotExposeConnectionErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config, err := pgxpool.ParseConfig("host=127.0.0.1 user=plan-test dbname=iori sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		config.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, &pgconn.PgError{Code: "28P01", Message: "private connection details"}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		start := time.Now()
		storage, err := OpenPostgresStoreWithRetry(ctx, config, &planFixtureAuthority{}, time.Second)
		if storage != nil || err != errPlanStore || time.Since(start) != 0 {
			t.Fatalf("plan store startup did not return a sanitized permanent failure: %v", err)
		}
	})
}

func TestPlanStoreStartupRetriesMissingPostgresService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config, err := pgxpool.ParseConfig("host=iori-postgres-rw.prt-iori.svc user=plan-test dbname=iori sslmode=verify-full")
		if err != nil {
			t.Fatal(err)
		}
		lookups, dials := 0, 0
		config.ConnConfig.LookupFunc = func(_ context.Context, host string) ([]string, error) {
			lookups++
			if lookups == 1 {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []string{"127.0.0.1"}, nil
		}
		config.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, x509.HostnameError{Certificate: &x509.Certificate{}}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		authority := &planFixtureAuthority{}
		start := time.Now()
		storage, err := OpenPostgresStore(ctx, config, authority)
		if storage != nil || err != errPlanStore || lookups != 1 || dials != 0 || time.Since(start) != 0 {
			t.Fatalf("single-attempt open returned after %s, %d lookups and %d dials: %v", time.Since(start), lookups, dials, err)
		}

		lookups = 0
		start = time.Now()
		storage, err = OpenPostgresStoreWithRetry(ctx, config, authority, time.Second)
		if storage != nil || err != errPlanStore || lookups != 2 || dials != 1 || time.Since(start) != 500*time.Millisecond {
			t.Fatalf("startup open returned after %s, %d lookups and %d dials: %v", time.Since(start), lookups, dials, err)
		}
	})
}

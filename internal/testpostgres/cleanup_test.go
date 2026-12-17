// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testpostgres

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestD6CleanupWaitsForCheckpointAndReportsBothFailures(t *testing.T) {
	for _, expire := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			exec := func(ctx context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
				calls++
				switch calls {
				case 1:
					if sql != "DROP DATABASE \"iori_d6_test\"" {
						t.Fatalf("unexpected statement %q", sql)
					}
					time.Sleep(time.Minute)
					if ctx.Err() != nil {
						t.Fatal("canceled during scheduled checkpoint")
					}
					if expire {
						time.Sleep(16 * time.Second)
						return pgconn.CommandTag{}, ctx.Err()
					}
				case 2:
					deadline, ok := ctx.Deadline()
					if sql != "DROP ROLE IF EXISTS \"iori_d6_role\"" || !ok || time.Until(deadline) != 5*time.Second {
						t.Fatal("role cleanup needs a fresh deadline")
					}
					if expire {
						return pgconn.CommandTag{}, &pgconn.PgError{Code: "2BP01", Message: "private detail"}
					}
				default:
					t.Fatal("unexpected retry")
				}
				return pgconn.CommandTag{}, nil
			}
			err := dropD6(exec, "iori_d6_test", "iori_d6_role")
			if calls != 2 || (err != nil) != expire {
				t.Fatalf("got %d calls, error %v", calls, err)
			}
			if expire && (!strings.Contains(err.Error(), "deadline exceeded") ||
				!strings.Contains(err.Error(), "SQLSTATE 2BP01") || strings.Contains(err.Error(), "private detail")) {
				t.Fatal("expected both sanitized failures")
			}
		})
	}
}

func TestD6CleanupRefusesOtherNames(t *testing.T) {
	for _, names := range [][2]string{{"postgres", "iori_d6_role"}, {"iori_d6_test", "postgres"}} {
		if err := dropD6(nil, names[0], names[1]); err == nil {
			t.Fatal("accepted unrelated database or role")
		}
	}
}

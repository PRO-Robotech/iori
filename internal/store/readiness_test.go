// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type readinessQuery func(context.Context, string, ...any) pgx.Row

func (q readinessQuery) QueryRow(ctx context.Context, statement string, args ...any) pgx.Row {
	return q(ctx, statement, args...)
}

type readinessRow func(...any) error

func (r readinessRow) Scan(columns ...any) error { return r(columns...) }

func TestSampleReadSession(t *testing.T) {
	primary := Primary{NodeName: "primary", SystemIdentifier: "8125704513830359164", Timeline: "00000002", ServerAddress: "192.0.2.10"}
	for _, test := range []struct {
		name     string
		contract DatabaseContract
	}{
		{name: "unscoped"},
		{name: "API runtime", contract: ContractAPIRuntime},
		{name: "API report", contract: ContractAPIReport},
	} {
		t.Run(test.name, func(t *testing.T) {
			contract := test.contract
			query := readinessQuery(func(_ context.Context, statement string, args ...any) pgx.Row {
				for _, item := range []string{"'cluster_name'", "pg_control_system()", "pg_walfile_name(s.lsn)", "inet_server_addr()", "pg_current_wal_insert_lsn()"} {
					if !strings.Contains(statement, item) {
						t.Errorf("missing serving identity field %s", item)
					}
				}
				for _, item := range []string{
					"pg_is_in_recovery", "synchronous_standby_names", "fsync", "full_page_writes", "wal_level", "synchronous_commit",
					"pg_current_wal_flush_lsn", "pg_backend_pid", "pg_catalog.pg_roles", "has_function_privilege",
				} {
					if strings.Contains(statement, item) {
						t.Errorf("read sample requested %s", item)
					}
				}
				for _, item := range []string{
					"pg_catalog.pg_database", "current_database()", "current_user OPERATOR(pg_catalog.=) session_user",
					"pg_catalog.to_regrole(pg_catalog.quote_ident(session_user))",
				} {
					if strings.Contains(statement, item) != (contract != "") {
						t.Errorf("unexpected contract identity projection for %s", item)
					}
				}
				if len(args) != 0 {
					t.Fatalf("expected identity derived from the SQL session, got query arguments %v", args)
				}
				return readinessRow(func(columns ...any) error {
					wantColumns := 5
					if contract != "" {
						wantColumns = 7
					}
					if len(columns) != wantColumns {
						t.Fatalf("scan destinations = %d, want %d", len(columns), wantColumns)
					}
					for i, value := range []string{primary.NodeName, primary.SystemIdentifier, primary.Timeline, primary.ServerAddress, "B/9"} {
						*columns[i].(*string) = value
					}
					if contract != "" {
						*columns[5].(*uint32) = 123
						*columns[6].(*uint32) = 456
					}
					return nil
				})
			})
			want := databaseSession{WALBoundary: WALBoundary{Primary: primary, InsertLSN: "B/9"}}
			if contract != "" {
				want.databaseOID, want.loginOID = 123, 456
			}
			if got, err := sampleReadSession(t.Context(), query, contract); err != nil || got != want {
				t.Fatalf("read sample = %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

func TestSampleReadSessionRejectsUnavailableBoundaries(t *testing.T) {
	for _, test := range []struct {
		name          string
		lsn           string
		databaseOID   uint32
		loginOID      uint32
		scanErr, want error
	}{
		{name: "standby", scanErr: &pgconn.PgError{Code: "55000"}, want: ErrWALSampleIneligible},
		{name: "permission denied", scanErr: &pgconn.PgError{Code: "42501"}, want: ErrWALUnavailable},
		{name: "missing position", databaseOID: 123, loginOID: 456, want: ErrWALSampleIneligible},
		{name: "unknown database", lsn: "B/9", loginOID: 456, want: ErrWALSampleIneligible},
		{name: "changed role", lsn: "B/9", databaseOID: 123, want: ErrWALSampleIneligible},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			query := readinessQuery(func(context.Context, string, ...any) pgx.Row {
				calls++
				return readinessRow(func(columns ...any) error {
					*columns[4].(*string) = test.lsn
					*columns[5].(*uint32) = test.databaseOID
					*columns[6].(*uint32) = test.loginOID
					return test.scanErr
				})
			})
			got, err := sampleReadSession(t.Context(), query, ContractAPIRuntime)
			if calls != 1 || got != (databaseSession{}) || !errors.Is(err, test.want) || test.scanErr != nil && !errors.Is(err, test.scanErr) {
				t.Fatalf("rejected sample = %+v, %v after %d queries", got, err, calls)
			}
		})
	}
	if got, err := sampleReadSession(t.Context(), nil, ContractWorkloadSnapshot); got != (databaseSession{}) || !errors.Is(err, ErrWALSampleIneligible) {
		t.Fatalf("unsupported read contract = %+v, %v", got, err)
	}
}

func TestAuthenticateJournalSessionReadsOnlyLoginAndSessionSettings(t *testing.T) {
	query := readinessQuery(func(_ context.Context, statement string, args ...any) pgx.Row {
		for _, item := range []string{"current_user = session_user", "session_user = $1", "'search_path'", "'server_encoding'", "'session_replication_role'", "'synchronous_commit'"} {
			if !strings.Contains(statement, item) {
				t.Errorf("journal connection authentication omitted %s", item)
			}
		}
		for _, item := range []string{"pg_is_in_recovery", "synchronous_standby_names", "fsync", "full_page_writes", "wal_level", "pg_control_system"} {
			if strings.Contains(statement, item) {
				t.Errorf("journal connection authentication requested %s", item)
			}
		}
		if len(args) != 1 || args[0] != ContractWorkloadSnapshot.Login() {
			t.Fatalf("journal connection authentication used login %v", args)
		}
		return readinessRow(func(columns ...any) error {
			*columns[0].(*bool) = true
			return nil
		})
	})
	if err := AuthenticateJournalSession(t.Context(), query, ContractWorkloadSnapshot); err != nil {
		t.Fatal(err)
	}
}

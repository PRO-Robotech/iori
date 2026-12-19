// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"context"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMigrationDatabaseWitness(t *testing.T) {
	for _, tc := range []struct {
		name    string
		witness migrationWitnessRow
		want    migrationDatabaseIssue
	}{
		{name: "migrator primary", witness: migrationWitnessRow{values: []bool{true, true, true, true, true}}},
		{name: "wrong owner", witness: migrationWitnessRow{values: []bool{false, true, true, true, true}},
			want: migrationDatabaseIssue{phase: "query", reason: "database_or_owner"}},
		{name: "no client certificate", witness: migrationWitnessRow{values: []bool{true, false, true, true, true}},
			want: migrationDatabaseIssue{phase: "query", reason: "client_certificate"}},
		{name: "waiting on primary", witness: migrationWitnessRow{values: []bool{true, true, false, true, true}},
			want: migrationDatabaseIssue{phase: "query", reason: "standby", retry: true}},
		{name: "read-only or wrong isolation", witness: migrationWitnessRow{values: []bool{true, true, true, false, true}},
			want: migrationDatabaseIssue{phase: "query", reason: "session_settings"}},
		{name: "other schema", witness: migrationWitnessRow{values: []bool{true, true, true, true, false}},
			want: migrationDatabaseIssue{phase: "query", reason: "schema_or_ledger"}},
		{name: "server shutting down", witness: migrationWitnessRow{err: &pgconn.PgError{Code: "57P01", Detail: "private instance ID"}},
			want: migrationDatabaseIssue{phase: "query", reason: "unavailable", sqlState: "57P01", retry: true}},
		{name: "unrecognized server SQL state", witness: migrationWitnessRow{err: &pgconn.PgError{Code: "untrusted-code"}},
			want: migrationDatabaseIssue{phase: "query", reason: "rejected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness := migrationWitnessDB{t: t, row: tc.witness}
			if got := verifyMigrationDatabase(t.Context(), witness); got != tc.want {
				t.Fatalf("readiness issue %q, want %q", got, tc.want)
			}
		})
	}
}

type migrationWitnessDB struct {
	t   *testing.T
	row migrationWitnessRow
}

func (s migrationWitnessDB) QueryRow(_ context.Context, query string, parameters ...any) pgx.Row {
	if query != migrationDatabaseSQL || !reflect.DeepEqual(parameters, []any{"kaname", "kaname_migrator"}) {
		s.t.Fatal("unexpected migration readiness query")
	}
	return s.row
}

type migrationWitnessRow struct {
	values []bool
	err    error
}

func (r migrationWitnessRow) Scan(destination ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, value := range r.values {
		*destination[i].(*bool) = value
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestStartupSchemaErrorKeepsDatabaseCauseInternal(t *testing.T) {
	database := &pgconn.PgError{
		Severity: "ERROR",
		Code:     "42501",
		Message:  "synthetic protected database value",
	}
	err := &startupSchemaError{
		pool:  "reports",
		cause: fmt.Errorf("query applied migrations: %w", database),
	}

	var stderr strings.Builder
	fmt.Fprintln(&stderr, err)
	const want = "verify PostgreSQL startup schema (reports pool)\n"
	if got := stderr.String(); got != want {
		t.Fatalf("printed startup diagnostic = %q, want %q", got, want)
	}
	var cause *pgconn.PgError
	if !errors.As(err, &cause) || cause != database {
		t.Fatal("original PostgreSQL error is unavailable to Go callers")
	}
}

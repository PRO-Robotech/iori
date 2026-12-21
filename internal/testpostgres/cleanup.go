// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package testpostgres provides cleanup for isolated PostgreSQL test databases.
package testpostgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CleanupD6 registers cleanup immediately after CREATE DATABASE on the verified
// local D6 cluster. Register child pools afterwards so they close before DROP.
func CleanupD6(t testing.TB, pool *pgxpool.Pool, database, role string) {
	t.Helper()
	t.Cleanup(func() {
		if err := dropD6(pool.Exec, database, role); err != nil {
			t.Errorf("clean up isolated D6 fixture: %v", err)
		}
	})
}

// CleanupD6Database registers cleanup for an isolated fixture whose login is
// managed separately. Register child pools after this cleanup.
func CleanupD6Database(t testing.TB, pool *pgxpool.Pool, database string) {
	t.Helper()
	if !strings.HasPrefix(database, "iori_d6_") {
		t.Fatal("expected isolated D6 database")
	}
	t.Cleanup(func() {
		if err := drop(pool.Exec, "DROP DATABASE", databaseBudget, database); err != nil {
			t.Errorf("clean up isolated D6 fixture: %v", err)
		}
	})
}

// DROP DATABASE waits for a forced checkpoint, which may queue behind
// a scheduled checkpoint (60 s observed). Leave room for both. Each role
// cleanup gets a separate deadline even when dropping the database failed.
const (
	databaseBudget = 75 * time.Second
	roleBudget     = 5 * time.Second
)

type execFunc func(context.Context, string, ...any) (pgconn.CommandTag, error)

func dropD6(exec execFunc, database, role string) error {
	if !strings.HasPrefix(database, "iori_d6_") || !strings.HasPrefix(role, "iori_d6_") {
		return errors.New("expected isolated D6 database and role")
	}
	dbErr := drop(exec, "DROP DATABASE", databaseBudget, database)
	roleErr := drop(exec, "DROP ROLE IF EXISTS", roleBudget, role)
	return errors.Join(dbErr, roleErr)
}

// CleanupRoles registers strict cleanup for a fully provisioned fixture.
// Drop dependent logins before their groups. Missing roles are errors.
func CleanupRoles(t testing.TB, pool *pgxpool.Pool, database string, groups ...[]string) {
	t.Helper()
	if !strings.HasPrefix(database, "iori_") || !strings.HasSuffix(database, "_test") {
		t.Fatal("expected isolated fixture database")
	}
	for _, group := range groups {
		for _, role := range group {
			if !strings.HasPrefix(role, "iori_") {
				t.Fatal("expected isolated fixture role")
			}
		}
	}
	t.Cleanup(func() {
		if err := drop(pool.Exec, "DROP DATABASE", databaseBudget, database); err != nil {
			t.Error(err)
		}
		for _, group := range groups {
			if err := drop(pool.Exec, "DROP ROLE", roleBudget, group...); err != nil {
				t.Error(err)
			}
		}
	})
}

func drop(exec execFunc, operation string, budget time.Duration, names ...string) error {
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = pgx.Identifier{name}.Sanitize()
	}
	_, err := exec(ctx, operation+" "+strings.Join(quoted, ", "))
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	failure := fmt.Sprintf("client error %T", err)
	switch {
	case errors.As(err, &pgErr):
		failure = "SQLSTATE " + pgErr.SQLState()
	case errors.Is(err, context.DeadlineExceeded):
		failure = "client deadline exceeded"
	case errors.Is(err, context.Canceled):
		failure = "client context canceled"
	}
	return fmt.Errorf("%s after %s (%s)", operation, time.Since(started).Round(time.Millisecond), failure)
}

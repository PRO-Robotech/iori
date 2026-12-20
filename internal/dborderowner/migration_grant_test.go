// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDatabaseMigrationGrantChecksOnlyExactHumanDatabase(t *testing.T) {
	const subject = "user:usr00000000000000001"
	source := "db-" + strings.Repeat("a", 64)
	allowed := true
	calls := 0
	check := func(_ context.Context, actor, object, relation string) (bool, error) {
		calls++
		if actor != subject || object != "iori_database:"+source || relation != "v_migratedatabase" {
			t.Fatalf("wrong migration authorization: actor=%q object=%q relation=%q", actor, object, relation)
		}
		return allowed, nil
	}
	if ok, err := CheckDatabaseMigration(t.Context(), check, subject, source); !ok || err != nil || calls != 1 {
		t.Fatalf("valid database migration check: %t, %v", ok, err)
	}
	allowed = false
	if ok, err := CheckDatabaseMigration(t.Context(), check, subject, source); ok || err != nil || calls != 2 {
		t.Fatalf("current denial reused an earlier grant: %t, %v", ok, err)
	}
	for _, candidate := range []struct{ actor, source string }{
		{"service_account:sva00000000000000001", source},
		{subject, "db-*"},
		{subject, "iori_database:" + source},
	} {
		if ok, err := CheckDatabaseMigration(t.Context(), check, candidate.actor, candidate.source); ok || !errors.Is(err, ErrDenied) || calls != 2 {
			t.Fatalf("invalid actor or object reached IAM: %t, %v", ok, err)
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"errors"
	"testing"
)

const (
	migrationQuestion = 133
	migrationUser     = "usr00000000000000001"
	migrationSource   = "db-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestKanameChecksOnlyTheInteractiveDatabaseMigrationGrant(t *testing.T) {
	ctx := WithTraceID(t.Context(), "request-123")
	claims := testClaims()
	claims["sub"], claims["kaname_principal_id"] = migrationUser, migrationUser
	bearer := testJWT(t, claims)
	authority, fixture := newAuthorityFor(t, bearer)
	fixture.initiatorQuestion.Store(migrationQuestion)
	fixture.allowed.Store(true)
	actor, err := authority.Authenticate(ctx, bearer)
	if err != nil {
		t.Fatal(err)
	}
	const object = "iori_database:" + migrationSource
	const relation = "v_migratedatabase"
	if allowed, err := authority.Check(ctx, actor, object, relation); err != nil || !allowed || fixture.checks.Load() != 1 {
		t.Fatalf("migration permission %v, error %v", allowed, err)
	}
	controller := actor
	controller.InstallationController = true
	workload := actor
	workload.SubjectID = "service_account:sva00000000000000001"
	for _, tc := range []struct {
		actor            Actor
		object, relation string
	}{
		{actor, object, "v_usedatabase"},
		{actor, object, "v_writespec"},
		{actor, object + "0", relation},
		{actor, "iori_database:primary", relation},
		{controller, object, relation},
		{workload, object, relation},
	} {
		if allowed, err := authority.Check(ctx, tc.actor, tc.object, tc.relation); allowed || err == nil {
			t.Fatal("accepted an invalid permission question")
		}
	}
	if allowed, err := authority.checkSubject(ctx, actor, actor.SubjectID, object, relation); err == nil || allowed {
		t.Fatal("migration allowed on the stored-initiator path")
	}
	fixture.revoked.Store(true)
	if allowed, err := authority.Check(ctx, actor, object, relation); allowed || !errors.Is(err, ErrUnauthenticated) || fixture.checks.Load() != 1 {
		t.Fatalf("revoked token reached IAM, err %v, checks %d", err, fixture.checks.Load())
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"errors"
	"testing"
	"time"
)

const (
	imageImportQuestion = 127
	imageImportUser     = "usr00000000000000001"
)

func TestKanameRechecksImageImportGrantAndTokenRevocationWithoutRetainingBearer(t *testing.T) {
	claims := testClaims()
	claims["sub"], claims["kaname_principal_id"] = imageImportUser, imageImportUser
	bearer := testJWT(t, claims)
	authority, fixture := newAuthorityFor(t, bearer)
	fixture.initiatorQuestion.Store(imageImportQuestion)
	fixture.allowed.Store(true)

	request, done := context.WithCancel(t.Context())
	actor, err := authority.Authenticate(request, bearer)
	if err != nil {
		done()
		t.Fatal(err)
	}
	tokenID, err := authority.ImageImportTokenID(request, actor)
	done()
	if err != nil || tokenID != "tok1" {
		t.Fatalf("expected only the verified token identifier, got %v", err)
	}
	ctx := WithTraceID(t.Context(), "request-123")
	expires := time.Now().Add(3 * time.Second)
	check := func() (bool, error) {
		return authority.CheckQueuedImageImport(ctx, actor.SubjectID, tokenID, initiatorApplicationID, expires)
	}
	introspections := fixture.introspections.Load()
	if allowed, err := check(); !allowed || err != nil || fixture.checks.Load() != 1 ||
		fixture.introspections.Load() != introspections {
		t.Fatalf("unexpected detached check %t, %v", allowed, err)
	}
	fixture.revoked.Store(true)
	if allowed, err := check(); allowed || !errors.Is(err, ErrUnauthenticated) || fixture.checks.Load() != 1 {
		t.Fatalf("revoked session reached authorization: %t, %v", allowed, err)
	}
	fixture.revoked.Store(false)
	fixture.allowed.Store(false)
	if allowed, err := check(); allowed || err != nil {
		t.Fatalf("revoked grant remained valid: %t, %v", allowed, err)
	}
}

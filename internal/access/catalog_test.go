// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"errors"
	"testing"
)

func TestCatalogAuthorityBindsInteractiveClientAndNativeAudience(t *testing.T) {
	claims := testClaims()
	claims["aud"] = []string{testIssuer}
	cfg, server := testAuthorityConfig(t, testJWT(t, claims))
	if _, err := NewCatalogAuthority(cfg); err == nil {
		t.Fatal("accepted the application's audience")
	}
	cfg.Audience = cfg.Issuer
	catalog, err := NewCatalogAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	ctx := WithTraceID(t.Context(), "request-123")
	actor, err := catalog.Authenticate(ctx, server.bearer)
	if err != nil {
		t.Fatal(err)
	}
	server.initiatorQuestion.Store(catalogAccountQuestion)
	server.allowed.Store(true)
	if ok, err := catalog.Check(ctx, actor, "account:acc1", "editor"); err != nil || !ok {
		t.Fatalf("account admission = %t, %v", ok, err)
	}
	server.initiatorQuestion.Store(catalogAccountViewerQuestion)
	if ok, err := catalog.Check(ctx, actor, "account:acc00000000000000001", "viewer"); err != nil || !ok {
		t.Fatalf("team membership lookup = %t, %v", ok, err)
	}
	server.initiatorQuestion.Store(catalogAccountQuestion)
	server.allowed.Store(false)
	if ok, err := catalog.Check(ctx, actor, "account:acc1", "editor"); err != nil || ok {
		t.Fatalf("stale decision = %t, %v", ok, err)
	}
	for _, q := range [][2]string{{"account:acc1", "admin"}, {"project:p", "viewer"}, {"iam_access_binding:ab", "editor"}, {"iam_service_account:a:b", "v_get"}, {"iori_environment:env1", "v_writespec"}} {
		if ok, err := catalog.Check(ctx, actor, q[0], q[1]); !errors.Is(err, ErrUnavailable) || ok {
			t.Fatalf("accepted foreign question %v", q)
		}
	}
	if ok, err := catalog.authority.Check(ctx, actor, "account:acc1", "editor"); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatal("application channel acquired native IAM scope")
	}
	actor.SubjectID = "user:other"
	if ok, err := catalog.Check(ctx, actor, "account:acc1", "editor"); ok || !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("accepted substituted subject")
	}
	if server.checks.Load() != 3 {
		t.Fatalf("unexpected number of native RPCs %d", server.checks.Load())
	}
	for _, patch := range []map[string]any{{"aud": []string{testIssuer, testAudience}}, {"act": map[string]any{"sub": "delegated"}}, {"client_id": "other"}} {
		wrong := testClaims()
		wrong["aud"] = testIssuer
		for k, v := range patch {
			wrong[k] = v
		}
		if _, err := catalog.Authenticate(ctx, testJWT(t, wrong)); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("accepted foreign OAuth profile")
		}
	}
	cfg.ServiceAccountClients = map[string]string{"k": "s"}
	if _, err := NewCatalogAuthority(cfg); err == nil {
		t.Fatal("accepted machine credentials")
	}
}

const (
	catalogAccountQuestion       = 10
	catalogAccountViewerQuestion = 11
)

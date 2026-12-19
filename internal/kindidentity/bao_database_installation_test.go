// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestBaoDatabasePlatformProjectedCredentials(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("read-only startup verification must not issue a Kubernetes request")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	cfg := databaseTokenTestConfig(t, server)
	tokens, err := NewBaoDatabaseEnrollmentTokenSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tokens.Close()
	root := filepath.Dir(cfg.KubernetesTokenPath)
	reader, writer := filepath.Join(root, "reader"), filepath.Join(root, "writer")
	now := time.Now()
	writeDatabaseTokenFixture(t, cfg.KubernetesTokenPath, databaseTokenTestJWT(t, now, kubernetesIssuer, nil))
	audience := func(name string) string { return (FoundationRole{Name: name}).Audience() }
	for name, path := range map[string]string{
		DatabaseEnrollmentPolicyIssuerRole: cfg.PolicyIssuerTokenPath, DatabaseEnrollmentRoleIssuerRole: cfg.RoleIssuerTokenPath,
		DatabaseDataPKIWriterRole: writer, DatabaseDataPKIReaderRole: reader,
	} {
		writeDatabaseTokenFixture(t, path, databaseTokenTestJWT(t, now, audience(name), nil))
	}
	want := databaseTokenTestJWT(t, now, audience(DatabaseDataPKIReaderRole), nil)
	writeDatabaseTokenFixture(t, reader, want)
	if got, _, err := tokens.databasePlatformReader(t.Context(), reader, writer); err != nil || got != want {
		t.Fatalf("projected PKI reader unavailable: %v", err)
	}
	if got, _, err := tokens.databasePlatformReader(t.Context(), writer, reader); err == nil || got != "" {
		t.Fatal("swapped PKI audiences")
	}
	for name, change := range map[string]func(map[string]any){
		"long lived": func(c map[string]any) { c["exp"] = now.Add(time.Hour).Unix() },
		"replaced account": func(c map[string]any) {
			c["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = kindPKITestID(8)
		},
	} {
		t.Run(name, func(t *testing.T) {
			writeDatabaseTokenFixture(t, writer, databaseTokenTestJWT(t, now, audience(DatabaseDataPKIWriterRole), change))
			if got, _, err := tokens.databasePlatformReader(t.Context(), reader, writer); err == nil || got != "" {
				t.Fatal("invalid platform credential accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, _, err := tokens.databasePlatformReader(ctx, reader, writer); err == nil || got != "" {
		t.Fatal("cancelled startup returned a credential")
	}
}

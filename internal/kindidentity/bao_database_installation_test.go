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
	readerJWT := databaseTokenTestJWT(t, now, audience(DatabaseDataPKIReaderRole), nil)
	policyJWT := databaseTokenTestJWT(t, now, audience(DatabaseEnrollmentPolicyIssuerRole), nil)
	roleJWT := databaseTokenTestJWT(t, now, audience(DatabaseEnrollmentRoleIssuerRole), func(c map[string]any) {
		c["exp"] = now.Add(5 * time.Minute).Unix()
	})
	for path, token := range map[string]string{
		cfg.PolicyIssuerTokenPath: policyJWT, cfg.RoleIssuerTokenPath: roleJWT, reader: readerJWT,
		writer: databaseTokenTestJWT(t, now, audience(DatabaseDataPKIWriterRole), nil),
	} {
		writeDatabaseTokenFixture(t, path, token)
	}
	credentials, err := tokens.databasePlatformCredentials(t.Context(), reader, writer)
	if err != nil || credentials.pkiReader != readerJWT || credentials.policyIssuer != policyJWT || credentials.roleIssuer != roleJWT ||
		credentials.expiresAt.Unix() != now.Add(5*time.Minute).Unix() {
		t.Fatalf("platform projections unavailable: %v", err)
	}
	if got, err := tokens.databasePlatformCredentials(t.Context(), writer, reader); err == nil || got != (databasePlatformCredentials{}) {
		t.Fatal("swapped PKI audiences")
	}
	writeDatabaseTokenFixture(t, cfg.RoleIssuerTokenPath, policyJWT)
	if got, err := tokens.databasePlatformCredentials(t.Context(), reader, writer); err == nil || got != (databasePlatformCredentials{}) {
		t.Fatal("wrong enrollment issuer audience was accepted")
	}
	writeDatabaseTokenFixture(t, cfg.RoleIssuerTokenPath, roleJWT)
	for name, change := range map[string]func(map[string]any){
		"long lived": func(c map[string]any) { c["exp"] = now.Add(time.Hour).Unix() },
		"replaced account": func(c map[string]any) {
			c["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = kindPKITestID(8)
		},
	} {
		t.Run(name, func(t *testing.T) {
			writeDatabaseTokenFixture(t, writer, databaseTokenTestJWT(t, now, audience(DatabaseDataPKIWriterRole), change))
			if got, err := tokens.databasePlatformCredentials(t.Context(), reader, writer); err == nil || got != (databasePlatformCredentials{}) {
				t.Fatal("invalid platform credential accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := tokens.databasePlatformCredentials(ctx, reader, writer); err == nil || got != (databasePlatformCredentials{}) {
		t.Fatal("cancelled startup returned a credential")
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProtectedVaultCLIUsesSeparateTrustedFileAndClient(t *testing.T) {
	const (
		audience = "vault-fixture"
		clientID = "fixture-vault-cli"
	)
	directory := protectedFixtureDir(t)
	var calls atomic.Int32
	headers := make(chan string, 8)
	fixture := configureVaultWriteCLI(t, directory, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		headers <- r.Header.Get("X-Iori-Vault-Authorization")
		if r.URL.RequestURI() != "/iori/v1/environments/"+writeVaultEnv+":validateSpec" ||
			r.Header.Get("Idempotency-Key") != "" {
			t.Error("unexpected spec validation request")
		}
		fmt.Fprint(w, `{"valid":true,"normalizationVersion":"1","spec":{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}}`)
	})
	specPath := filepath.Join(directory, "spec.json")
	writeFixture(t, specPath, []byte(`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web"}]}`))
	tokenPath := filepath.Join(directory, "vault-token")
	t.Setenv("IORI_VAULT_TOKEN_FILE", tokenPath)
	t.Setenv("IORI_VAULT_AUDIENCE", audience)
	t.Setenv("IORI_VAULT_CLIENT_ID", clientID)
	args := []string{"spec", "validate", "--env", writeVaultEnv, "--spec", specPath}

	good := signedFixtureForAudience(t, fixture.private, "fixture-user", clientID, []string{audience})
	writeFixture(t, tokenPath, []byte(good+"\n"))
	var output, diagnostics bytes.Buffer
	if code := run(t.Context(), args, &output, &diagnostics); code != 0 || calls.Load() != 1 || diagnostics.Len() != 0 {
		t.Fatalf("validation failed with code %d, requests %d", code, calls.Load())
	}
	if header := <-headers; header != "Bearer "+good {
		t.Fatal("the separately verified Vault credential did not reach the configured API")
	}

	for _, tc := range []struct {
		name     string
		subject  string
		client   string
		audience any
	}{
		{name: "primary audience", subject: "fixture-user", client: clientID, audience: "iori-fixture"},
		{name: "multiple audiences", subject: "fixture-user", client: clientID, audience: []string{audience, "other"}},
		{name: "other subject", subject: "other-user", client: clientID, audience: audience},
		{name: "unregistered human client", subject: "fixture-user", client: "fixture-cli", audience: audience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := signedFixtureForAudience(t, fixture.private, tc.subject, tc.client, tc.audience)
			writeFixture(t, tokenPath, []byte(bad))
			output.Reset()
			diagnostics.Reset()
			if code := run(t.Context(), args, &output, &diagnostics); code != 3 || calls.Load() != 1 ||
				output.Len() != 0 || !strings.Contains(diagnostics.String(), "Vault credential verification failed") ||
				strings.Contains(diagnostics.String(), bad) || strings.Contains(diagnostics.String(), tokenPath) {
				t.Fatalf("unusable Vault credential did not fail locally with safe diagnostics, code %d", code)
			}
		})
	}
}

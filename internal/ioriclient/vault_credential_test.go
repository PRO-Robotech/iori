// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const testVaultJWT = "fixture-vault.payload.signature"

func TestVaultCredentialIsScopedToRelevantOperations(t *testing.T) {
	const (
		configID = "icf-0123456789abcdefg"
		secretID = "ise-0123456789abcdefg"
	)
	headers := make(chan string, 16)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testBearer {
			t.Error("supplemental authorization changed the primary credential")
		}
		headers <- r.Header.Get(vaultAuthorizationHeader)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	config := testConfig(t, server)
	var fetches int
	config.VaultCredentials = func(context.Context) (Credential, error) {
		fetches++
		return Credential{Bearer: testVaultJWT, SubjectID: "user:usr-test", ClientID: "separate-vault-client"}, nil
	}
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	expectHeader := func(t *testing.T, vault bool) {
		t.Helper()
		want := ""
		if vault {
			want = "Bearer " + testVaultJWT
		}
		select {
		case got := <-headers:
			if got != want {
				t.Fatal("the Vault credential was used on the wrong operation")
			}
		default:
			t.Fatal("the operation did not reach the configured Iori origin")
		}
	}
	for _, tc := range []struct {
		name  string
		vault bool
		call  func(context.Context)
	}{
		{name: "metadata list", call: func(ctx context.Context) {
			_, _, _ = client.ListVaultItems(ctx, "secret", testEnv, CatalogPage{})
		}},
		{name: "secret metadata", call: func(ctx context.Context) {
			_, _, _, _ = client.GetVaultItem(ctx, "secret", secretID, false)
		}},
		{name: "config metadata", call: func(ctx context.Context) {
			_, _, _, _ = client.GetVaultItem(ctx, "config", configID, false)
		}},
		{name: "config values", vault: true, call: func(ctx context.Context) {
			_, _, _, _ = client.GetVaultItem(ctx, "config", configID, true)
		}},
		{name: "secret values", vault: true, call: func(ctx context.Context) {
			_, _, _, _ = client.ReadVaultSecret(ctx, secretID, 1)
		}},
		{name: "spec validation", vault: true, call: func(ctx context.Context) {
			_, _, _ = client.ValidateSpec(ctx, testEnv, replaceInput().Spec)
		}},
		{name: "spec replacement", vault: true, call: func(ctx context.Context) {
			_, _, _ = client.ReplaceSpec(ctx, &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), testKey)
		}},
		{name: "saved receipt", call: func(ctx context.Context) { _, _, _ = client.GetOperation(ctx, testOperation) }},
		{name: "status", call: func(ctx context.Context) { _, _, _ = client.GetRevisionStatus(ctx, testEnv, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.call(t.Context())
			expectHeader(t, tc.vault)
		})
	}
	for _, pair := range []struct{ kind, id string }{{"secret", secretID}, {"config", configID}} {
		for _, action := range []string{"create", "update", "delete"} {
			t.Run(pair.kind+" "+action, func(t *testing.T) {
				input := vaultinput.Input{Kind: pair.kind, Operation: action, TargetID: pair.id, ExpectedVersion: 1,
					Values: map[string]string{"key": "value"}}
				if action == "create" {
					input.TargetID, input.Name, input.ExpectedVersion = testEnv, "example", 0
				}
				if action == "delete" {
					input.Values = nil
				}
				write, err := PrepareVaultWrite(input)
				if err != nil {
					t.Fatal(err)
				}
				_, _, _ = client.WriteVaultItem(t.Context(), write, testKey)
				expectHeader(t, true)
			})
		}
	}
	if fetches != 10 {
		t.Fatalf("Vault credentials were fetched %d times for ten covered operations", fetches)
	}
}

func TestInvalidVaultCredentialFailsBeforeMutationDispatch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	config := testConfig(t, server)
	for _, tc := range []struct {
		name       string
		credential Credential
		err        error
	}{
		{name: "provider failure", err: errors.New("file-path-and-credential-must-stay-private")},
		{name: "wrong subject", credential: Credential{Bearer: testVaultJWT, SubjectID: "user:other", ClientID: "vault-client"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.VaultCredentials = func(context.Context) (Credential, error) { return tc.credential, tc.err }
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			_, _, err = client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, replaceInput(), testKey)
			if ExitCode(err) != 3 || errors.Is(err, ErrAmbiguous) || requests.Load() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatalf("expected a safe, local credential failure, got %v", err)
			}
		})
	}
}

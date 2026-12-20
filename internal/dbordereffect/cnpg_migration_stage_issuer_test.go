// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestCNPGMigrationTokenIssuerPinsJournalRoleAndPolicy(t *testing.T) {
	record := testCNPGMigrationLeaseRecord(t)
	path, err := CNPGMigrationStagePath(record, CNPGMigrationStageCreate)
	if err != nil {
		t.Fatal(err)
	}
	claim := CNPGMigrationStageClaim{Record: record, Namespace: "platform-migration", Action: CNPGMigrationStageCreate, Path: path}
	name, policy, err := CNPGMigrationStagePolicy(claim)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                                           string
		foreignPolicy, closeDuringMint, malformedClaim bool
	}{
		{name: "issued"},
		{name: "widened policy", foreignPolicy: true},
		{name: "closed before release", closeDuringMint: true},
		{name: "malformed claim", malformedClaim: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var minted, policyWritten, roleWritten atomic.Bool
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Vault-Namespace") != claim.Namespace || r.Header.Get("X-Vault-Token") != "fixture.platform" {
					t.Error("native request escaped the authenticated OpenBao scope")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				var result map[string]any
				switch r.URL.Path {
				case "/v1/sys/policies/acl/" + name:
					if r.Method == http.MethodPost {
						var body map[string]any
						if json.NewDecoder(r.Body).Decode(&body) != nil || body["policy"] != policy ||
							body["cas"] != "-1" || body["cas_required"] != true || policyWritten.Swap(true) {
							t.Error("native policy enrollment escaped create-only exact ACL")
						}
						w.WriteHeader(http.StatusNoContent)
						return
					}
					if !policyWritten.Load() {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					observed := policy
					if tc.foreignPolicy {
						observed = "wrong fixture policy"
					}
					result = map[string]any{"data": map[string]any{"name": name, "policy": observed, "version": 1, "cas_required": true,
						"allow_wildcards_in_identity_templates": false, "allow_slashes_in_identity_templates": false}}
				case "/v1/auth/token/roles/" + name:
					if r.Method == http.MethodPost {
						var body map[string]any
						if json.NewDecoder(r.Body).Decode(&body) != nil || body["allowed_policies"] != name ||
							body["token_num_uses"] != "1" || body["token_no_default_policy"] != true || roleWritten.Swap(true) {
							t.Error("native token role escaped its single-use policy")
						}
						w.WriteHeader(http.StatusNoContent)
						return
					}
					if !roleWritten.Load() {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					result = map[string]any{"data": map[string]any{"name": name, "allowed_policies": []string{name},
						"disallowed_policies": []string{"default"}, "orphan": true, "renewable": false, "token_no_default_policy": true,
						"token_type": "service", "token_num_uses": 1, "path_suffix": "", "period": 0, "token_period": 0, "token_explicit_max_ttl": 5}}
				case "/v1/auth/token/create/" + name:
					var create nativeOpenBaoScalarCreateRequest
					if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&create) != nil ||
						create.Policies != name || create.NumUses != "1" || create.NoDefaultPolicy != "true" || minted.Swap(true) {
						t.Error("native token issuance escaped the exact role or TTL")
					}
					result = map[string]any{"auth": map[string]any{"client_token": "fixture.stage", "accessor": "fixture.accessor",
						"policies": []string{name}, "token_policies": []string{name}, "identity_policies": []string{}, "lease_duration": 1,
						"renewable": false, "entity_id": "", "token_type": "service", "orphan": true, "num_uses": 1}}
				default:
					t.Errorf("unexpected control path %q", r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_ = json.NewEncoder(w).Encode(result)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			var calls []string
			issuer, err := NewCNPGMigrationStageIssuer(CNPGMigrationStageIssuerConfig{
				InstallationID: claim.Record.Request.Job.InstallationID, RootCAs: roots,
				Vault:            vaultkv.Endpoint{Origin: server.URL, Namespace: claim.Namespace, KVMount: CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth},
				ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: time.Second,
				ReadLease: func(_ context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
					calls = append(calls, "lease")
					if request != record.Request {
						return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
					}
					current := record
					if tc.closeDuringMint && minted.Load() {
						current.Phase, current.Version = CNPGMigrationClosing, current.Version+1
					}
					return current, nil
				},
				Credentials: func(_ context.Context, req CNPGMigrationStageClaim, method, path string) (OpenBaoBindingNativeRequestCredential, error) {
					if req != claim {
						t.Fatal("changed protected claim reached native credentials")
					}
					calls = append(calls, method+" "+path)
					return OpenBaoBindingNativeRequestCredential{Token: "fixture.platform", Namespace: req.Namespace,
						Path: path, ExpiresAt: time.Now().Add(time.Minute / 4)}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer issuer.Close()
			request := claim
			if tc.malformedClaim {
				request.Path += "-other"
			}
			grant, err := issuer.Issue(t.Context(), request)
			if tc.name == "issued" {
				if err != nil || grant.Claim != claim || grant.Token != "fixture.stage" || !time.Now().Before(grant.ExpiresAt) ||
					!slices.Equal([]string{calls[0], calls[len(calls)-1]}, []string{"lease", "lease"}) {
					t.Fatalf("exact native issue failed: %v, %v", calls, err)
				}
			} else if !errors.Is(err, dborderowner.ErrDenied) || grant.Token != "" || minted.Load() != tc.closeDuringMint {
				t.Fatalf("uncertain lease or policy issued a child: %v, %v", calls, err)
			}
		})
	}
}

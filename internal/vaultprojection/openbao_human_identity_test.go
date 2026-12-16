// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestHumanProjectionIdentityRequiresExactReadOnlyLookup(t *testing.T) {
	const userID = "usr00000000000000001"
	const subject = "user:" + userID
	const clientID = "vault-fixture-client"
	const profileReadToken = "hvs.fixture-profile-read"
	for _, test := range []struct {
		name, field string
		value       any
		code        int
		want        error
	}{
		{name: "absent first-use alias", code: http.StatusNoContent},
		{name: "exact identity", code: http.StatusOK},
		{"direct policy", "policies", []string{"another"}, http.StatusOK, errVaultMetadataDrift},
		{"group policy", "inherited_group_ids", []string{metadataFixtureParent}, http.StatusOK, errVaultMetadataDrift},
		{"missing memberships", "direct_group_ids", nil, http.StatusOK, errVaultMetadataDrift},
		{"changed alias", "aliases", []map[string]string{{"name": "another"}}, http.StatusOK, errVaultMetadataDrift},
		{"disabled entity", "disabled", true, http.StatusOK, errVaultMetadataDrift},
		{"unknown endpoint", "", nil, http.StatusNotFound, errVaultMetadataIO},
		{"lookup credential denied", "", nil, http.StatusForbidden, errVaultMetadataIO},
	} {
		t.Run(test.name, func(t *testing.T) {
			var replies map[string]map[string]any
			var calls atomic.Int32
			var identity map[string]any
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Vault-Token") != profileReadToken {
					t.Error("identity proof used a credential outside the profile reader")
				}
				if r.URL.Path == "/v1/identity/lookup/entity" {
					calls.Add(1)
					var input map[string]string
					accessor := replies[openBaoFixtureMount]["accessor"].(string)
					if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&input) != nil ||
						!maps.Equal(input, map[string]string{"alias_name": userID, "alias_mount_accessor": accessor}) {
						t.Error("identity lookup did not use the exact alias and mount")
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(test.code)
					if test.code != http.StatusNoContent {
						_ = json.NewEncoder(w).Encode(map[string]any{"data": identity})
					}
					return
				}
				reply, known := replies[r.URL.Path]
				if !known || r.Method != http.MethodGet {
					t.Error("identity proof reached an endpoint outside JWT profile reads and alias lookup")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"data": reply})
			}))
			t.Cleanup(server.Close)
			cfg, _, replyData := openBaoMetadataFixtureData(t, server, "", subject)
			identity = maps.Clone(replyData[metadataFixtureEntity])
			for _, field := range []string{"policies", "group_ids", "direct_group_ids", "inherited_group_ids"} {
				identity[field] = []string{}
			}
			identity["merged_entity_ids"] = nil
			if test.field != "" {
				if test.value == nil {
					delete(identity, test.field)
				} else {
					identity[test.field] = test.value
				}
			}
			role := replyData[openBaoFixtureRole]
			role["bound_audiences"] = []string{"urn:vault:human"}
			role["bound_claims_type"] = "string"
			role["bound_claims"] = map[string]string{"kaname_principal_type": "user", "client_id": clientID}
			role["token_policies_template_claims"] = true
			role["token_policies"] = []string{openBaoHumanPolicyPrefix(cfg.InstallationID) + "{{.sub}}"}
			replies = map[string]map[string]any{
				openBaoFixtureMount: replyData[openBaoFixtureMount], openBaoFixtureConfig: replyData[openBaoFixtureConfig],
				openBaoFixtureRole: role,
			}
			cfg.OpenBao.HumanTokenPolicies = &OpenBaoHumanTokenPolicies{InstallationID: cfg.InstallationID, ClientID: clientID}
			cfg.OpenBao.Audiences = []string{"urn:vault:human"}
			cfg.SubjectEntityIDs = nil
			cfg.Token, cfg.ProfileReadToken = "hvs.fixture-metadata", profileReadToken
			client, err := NewVaultMetadataClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if err := client.VerifyHumanProjectionIdentity(t.Context(), subject); !errors.Is(err, test.want) {
				t.Fatalf("identity proof returned %v, want %v", err, test.want)
			}
			if err := client.VerifyHumanProjectionIdentity(t.Context(), "service_account:"+userID); !errors.Is(err, errVaultMetadataScope) ||
				calls.Load() != 1 {
				t.Fatal("identity lookup accepted an unscoped subject")
			}
		})
	}
}

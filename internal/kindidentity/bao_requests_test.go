// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

const fixtureJWTMount = "auth_jwt_identity123"

func fixtureBaoRequests() []baoRequest {
	plan := []baoRequest{
		{Path: "sys/mounts/iori-kv", Data: json.RawMessage(`{"type":"kv","options":{"version":"2"}}`)},
		{Path: "sys/auth/iori-kind", Data: json.RawMessage(`{"type":"jwt","local":false,"config":{"case_sensitive_alias":true,"token_type":"service"}}`)},
		{Path: "sys/auth/iori-workload", Data: json.RawMessage(`{"type":"jwt","local":false,"config":{"case_sensitive_alias":true,"token_type":"service"}}`)},
		{Path: "auth/iori-kind/config", Data: json.RawMessage(`{"bound_issuer":"https://kaname.prt-kaname.svc.cluster.local:9096","skip_jwks_validation":true}`)},
		{Path: "auth/iori-workload/config", Data: json.RawMessage(`{"bound_issuer":"https://kaname.prt-kaname.svc.cluster.local:9096","skip_jwks_validation":true}`)},
		{Path: "auth/iori-workload/role/kaname", Data: json.RawMessage(`{"role_type":"jwt","token_no_default_policy":true}`)},
		{Path: "sys/mounts/iori-d5-kv", Data: json.RawMessage(`{"type":"kv","description":"Iori database order bindings","options":{"version":"2"}}`)},
		{Path: "sys/auth/iori-d5-cert", Data: json.RawMessage(`{"type":"cert","description":"Iori database binding certificate identities","config":{"token_type":"service","default_lease_ttl":"30s","max_lease_ttl":"30s"}}`)},
	}
	for _, access := range projectionAccessors {
		role := access.name()
		policy := json.RawMessage(`{"policy":"{\"path\":{\"sys/mounts/auth/iori-kind\":{\"capabilities\":[\"read\"]}}}"}`)
		if access.purpose == "profile" {
			policy = json.RawMessage(`{"policy":"{\"path\":{\"identity/lookup/entity\":{\"capabilities\":[\"update\"],\"required_parameters\":[\"alias_mount_accessor\",\"alias_name\"],\"allowed_parameters\":{\"alias_mount_accessor\":[\"{{iori:auth-accessor:iori-kind}}\"],\"alias_name\":[\"usr*\"]}}}}"}`)
		}
		plan = append(plan, baoRequest{Path: "sys/policies/acl/" + role, Data: policy}, baoRequest{
			Path: access.path(),
			Data: json.RawMessage(`{"token_policies":["` + role + `"],"token_no_default_policy":true}`),
		})
	}
	return plan
}

func TestOpenBaoBootstrapConfigurationBindsOnlyObservedJWTMount(t *testing.T) {
	plan := fixtureBaoRequests()
	var mu sync.Mutex
	var policies []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		if r.Header.Get("X-Vault-Token") != "configuration-fixture-token" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
			t.Error("unexpected bootstrap authority or destination")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || bytes.Contains(body, []byte("{{iori:")) {
			t.Error("configuration sent an unresolved reference")
		}
		if strings.HasPrefix(path, "sys/policies/acl/") && strings.HasSuffix(path, "-profile") {
			var payload map[string]string
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Error("could not decode the policy request")
			}
			var policy struct {
				Path map[string]struct {
					Allowed map[string][]string `json:"allowed_parameters"`
				} `json:"path"`
			}
			if err := json.Unmarshal([]byte(payload["policy"]), &policy); err != nil ||
				!slices.Equal(policy.Path["identity/lookup/entity"].Allowed["alias_mount_accessor"], []string{fixtureJWTMount}) ||
				!slices.Equal(policy.Path["identity/lookup/entity"].Allowed["alias_name"], []string{"usr*"}) {
				t.Error("policy failed to bind lookup to the observed JWT accessor and configured alias scope")
			}
			policies = append(policies, strings.TrimPrefix(path, "sys/policies/acl/"))
		}
		answerBaoConfiguration(w, path)
	}))
	t.Cleanup(server.Close)
	if err := (baoClient{origin: server.URL, http: server.Client()}).configure(t.Context(), plan, "configuration-fixture-token"); err != nil {
		t.Fatal("could not configure a valid closed bootstrap plan")
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(policies, []string{"iori-projection-proof-profile", "iori-projection-reconcile-profile"}) {
		t.Fatal("configuration did not bind both JWT policies")
	}
}

func TestOpenBaoBootstrapStopsOnUntrustedMountResponses(t *testing.T) {
	for _, tc := range []struct{ name, path, response, want string }{
		{"wrong accessor role", "sys/mounts/auth/iori-kind", `{"data":{"type":"jwt","accessor":"auth_cert_foreign"}}`, "invalid OpenBao authentication mount identity"},
		{"wrong mount type", "sys/mounts/auth/iori-kind", `{"data":{"type":"kubernetes","accessor":"auth_jwt_expected"}}`, "invalid OpenBao authentication mount identity"},
		{"missing accessor", "sys/mounts/auth/iori-kind", `{"data":{"type":"jwt"}}`, "invalid OpenBao authentication mount identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			returnedRejection := false
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if returnedRejection {
					t.Error("configuration sent a later request after an untrusted response")
				}
				path := strings.TrimPrefix(r.URL.Path, "/v1/")
				if path == tc.path {
					returnedRejection = true
					_, _ = w.Write([]byte(tc.response))
					return
				}
				answerBaoConfiguration(w, path)
			}))
			t.Cleanup(server.Close)
			err := (baoClient{origin: server.URL, http: server.Client()}).configure(t.Context(), fixtureBaoRequests(), "configuration-fixture-token")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatal("configuration did not reject the untrusted response")
			}
		})
	}
}

func answerBaoConfiguration(w http.ResponseWriter, path string) {
	switch path {
	case "sys/mounts/auth/iori-kind":
		writeBaoFixtureJSON(w, map[string]any{"data": map[string]string{"type": "jwt", "accessor": fixtureJWTMount}})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	fixtureJWTMount  = "auth_jwt_identity123"
	fixtureCertMount = "auth_cert_projection456"
)

var fixtureRoleIDs = map[string]string{
	"iori-projection-proof-metadata":     "ef100000-1234-4000-8000-000000000001",
	"iori-projection-proof-profile":      "ef100000-1234-4000-8000-000000000002",
	"iori-projection-reconcile-metadata": "ef100000-1234-4000-8000-000000000003",
	"iori-projection-reconcile-profile":  "ef100000-1234-4000-8000-000000000004",
}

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
		{Path: "sys/auth/iori-projection-cert", Data: json.RawMessage(`{"type":"cert","local":false,"description":"Iori projection owner certificate identities","config":{"case_sensitive_alias":true,"token_type":"service","default_lease_ttl":"30s","max_lease_ttl":"30s"}}`)},
	}
	for _, role := range []string{"iori-projection-proof-metadata", "iori-projection-proof-profile", "iori-projection-reconcile-metadata",
		"iori-projection-reconcile-profile", "iori-projection-install-readback"} {
		policy := json.RawMessage(`{"policy":"{\"path\":{\"sys/mounts/auth/iori-kind\":{\"capabilities\":[\"read\"]}}}"}`)
		if strings.HasSuffix(role, "-profile") {
			policy = json.RawMessage(`{"policy":"{\"path\":{\"identity/lookup/entity\":{\"capabilities\":[\"update\"],\"required_parameters\":[\"alias_mount_accessor\",\"alias_name\"],\"allowed_parameters\":{\"alias_mount_accessor\":[\"{{iori:auth-accessor:iori-kind}}\"],\"alias_name\":[\"usr*\"]}}}}"}`)
		}
		plan = append(plan, baoRequest{Path: "sys/policies/acl/" + role, Data: policy}, baoRequest{
			Path: "auth/iori-projection-cert/certs/" + role,
			Data: json.RawMessage(`{"allowed_common_names":["` + role + `"],"token_policies":["` + role + `"],"token_no_default_policy":true}`),
		})
		if role != "iori-projection-install-readback" {
			plan = append(plan, baoRequest{Path: "identity/entity/name/" + role, Data: json.RawMessage(`{"disabled":false,"policies":[]}`)}, baoRequest{
				Path: "identity/entity-alias",
				Data: json.RawMessage(`{"name":"` + role + `","canonical_id":"{{iori:entity-id:` + role + `}}","mount_accessor":"{{iori:auth-accessor:iori-projection-cert}}"}`),
			})
		}
	}
	return plan
}

func writeBaoPlan(t *testing.T, plan []baoRequest) string {
	t.Helper()
	dir := t.TempDir()
	for file, requests := range map[string][]baoRequest{"jwt.json": plan[1:6], "d5.json": plan[6:]} {
		data, err := json.Marshal(requests)
		if err != nil || os.WriteFile(filepath.Join(dir, file), data, 0600) != nil {
			t.Fatal("could not write the test bootstrap requests")
		}
	}
	return dir
}

func TestOpenBaoBootstrapPlanRejectsUnsafeSequencesAndReferences(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]baoRequest) []baoRequest
		want   string
	}{
		{"unexpected path", func(p []baoRequest) []baoRequest { p[5].Path = "sys/auth/other"; return p }, "unexpected OpenBao installation request"},
		{"unexpected ordering", func(p []baoRequest) []baoRequest { p[6], p[7] = p[7], p[6]; return p }, "unexpected OpenBao installation request"},
		{"incomplete", func(p []baoRequest) []baoRequest { return p[:len(p)-1] }, "incomplete OpenBao installation sequence"},
		{"scalar payload", func(p []baoRequest) []baoRequest { p[2].Data = json.RawMessage(`true`); return p }, "unexpected OpenBao installation request"},
		{"foreign alias role", func(p []baoRequest) []baoRequest {
			p[12].Data = bytes.Replace(p[12].Data, []byte("proof-metadata"), []byte("reconcile-metadata"), 1)
			return p
		}, "invalid initial OpenBao certificate association"},
		{"foreign alias ID marker", func(p []baoRequest) []baoRequest {
			p[12].Data = bytes.Replace(p[12].Data, []byte("entity-id:iori-projection-proof-metadata"), []byte("entity-id:iori-projection-proof-profile"), 1)
			return p
		}, "invalid initial OpenBao certificate association"},
		{"foreign mount marker", func(p []baoRequest) []baoRequest {
			p[12].Data = bytes.Replace(p[12].Data, []byte("auth-accessor:iori-projection-cert"), []byte("auth-accessor:iori-kind"), 1)
			return p
		}, "invalid initial OpenBao certificate association"},
		{"marker outside a profile policy", func(p []baoRequest) []baoRequest { p[9].Data = p[13].Data; return p }, "unknown OpenBao installation reference"},
		{"unknown marker inside a profile policy", func(p []baoRequest) []baoRequest {
			p[13].Data = bytes.Replace(p[13].Data, []byte("auth-accessor:iori-kind"), []byte("auth-accessor:foreign"), 1)
			return p
		}, "unknown OpenBao installation reference"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readBootstrapPlan(writeBaoPlan(t, tc.change(fixtureBaoRequests()))); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("bootstrap plan was not rejected as %q", tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"unknown request field", func(data []byte) []byte {
			return bytes.Replace(data, []byte(`{"path"`), []byte(`{"operation":"read","path"`), 1)
		}},
		{"trailing JSON", func(data []byte) []byte { return append(data, []byte(" []")...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeBaoPlan(t, fixtureBaoRequests())
			path := filepath.Join(dir, "jwt.json")
			// Retain all five entries to exercise the decoder independently of the count check.
			valid, err := os.ReadFile(path)
			if err != nil {
				t.Fatal("could not read the test bootstrap requests")
			}
			if err := os.WriteFile(path, tc.change(valid), 0600); err != nil {
				t.Fatal("could not change the test bootstrap requests")
			}
			if _, err := readBootstrapPlan(dir); err == nil || !strings.Contains(err.Error(), "invalid OpenBao installation profile") {
				t.Fatal("bootstrap plan accepted invalid request framing")
			}
		})
	}
}

func TestOpenBaoBootstrapConfigurationResolvesOnlyObservedIDs(t *testing.T) {
	plan, err := readBootstrapPlan(writeBaoPlan(t, fixtureBaoRequests()))
	if err != nil {
		t.Fatal("the fixture bootstrap plan was rejected")
	}
	var mu sync.Mutex
	var aliases, policies []string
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
		if path == "identity/entity-alias" {
			var fields map[string]string
			if err := json.Unmarshal(body, &fields); err != nil || len(fields) != 3 || fixtureRoleIDs[fields["name"]] == "" ||
				fields["canonical_id"] != fixtureRoleIDs[fields["name"]] || fields["mount_accessor"] != fixtureCertMount {
				t.Error("certificate association failed to preserve the observed entity and cert accessor")
			}
			aliases = append(aliases, fields["name"])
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
	if !slices.Equal(aliases, []string{"iori-projection-proof-metadata", "iori-projection-proof-profile",
		"iori-projection-reconcile-metadata", "iori-projection-reconcile-profile"}) ||
		!slices.Equal(policies, []string{"iori-projection-proof-profile", "iori-projection-reconcile-profile"}) {
		t.Fatal("configuration did not bind the four distinct entities and both JWT policies in order")
	}
}

func TestOpenBaoBootstrapStopsOnUntrustedMountOrEntityResponses(t *testing.T) {
	for _, tc := range []struct{ name, path, response, want string }{
		{"wrong accessor role", "sys/mounts/auth/iori-kind", `{"data":{"type":"jwt","accessor":"auth_cert_foreign"}}`, "invalid OpenBao authentication mount identity"},
		{"wrong mount type", "sys/mounts/auth/iori-projection-cert", `{"data":{"type":"jwt","accessor":"auth_cert_foreign"}}`, "invalid OpenBao authentication mount identity"},
		{"malformed entity identity", "identity/entity/name/iori-projection-proof-metadata", `{"data":{"id":"not-a-uuid"}}`, "invalid initial OpenBao entity identity"},
		{"missing entity identity", "identity/entity/name/iori-projection-proof-metadata", `{"data":{}}`, "invalid initial OpenBao entity identity"},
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
	case "sys/mounts/auth/iori-projection-cert":
		writeBaoFixtureJSON(w, map[string]any{"data": map[string]string{"type": "cert", "accessor": fixtureCertMount}})
	default:
		if role := strings.TrimPrefix(path, "identity/entity/name/"); role != path {
			writeBaoFixtureJSON(w, map[string]any{"data": map[string]string{"id": fixtureRoleIDs[role]}})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
)

const activationFixtureClient = "oic-0123456789abcdefg"

var activationFixturePaths = []string{
	"read auth/iori-kind/config",
	"read auth/iori-workload/config",
	"read auth/iori-workload/role/kaname",
	"read auth/iori-kind/role/kaname",
}

func TestActivatePlatformLoginRequiresExactReadback(t *testing.T) {
	endpointErr := errors.New("fixture endpoint unavailable")
	startsMissing := func(f *platformActivationFixture) { delete(f.data, platformHumanRolePath) }
	for _, tc := range []struct {
		name      string
		setup     func(*platformActivationFixture)
		wantWrite bool
		wantError bool
	}{
		{name: "matching role already active"},
		{name: "create after wrapped confirmed absence", setup: startsMissing, wantWrite: true},
		{name: "lost acknowledgment with exact role readback", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.writeErr = endpointErr
		}, wantWrite: true},
		{name: "write failed and role stayed absent", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.writeErr, f.confirmWrite = endpointErr, false
		}, wantWrite: true, wantError: true},
		{name: "success response with role still absent", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.confirmWrite = false
		}, wantWrite: true, wantError: true},
		{name: "fresh read returns a different role", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.writtenRole["token_no_default_policy"] = false
		}, wantWrite: true, wantError: true},
		{name: "writer cannot change the pinned receipt client", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.mutateRequest = true
		}, wantWrite: true, wantError: true},
		{name: "different existing receipt client", setup: func(f *platformActivationFixture) {
			f.data[platformHumanRolePath]["bound_claims"] = map[string]any{
				"client_id": "oic-00000000000000000", "kaname_principal_type": "user",
			}
		}, wantError: true},
		{name: "an ordinary missing-sounding error cannot authorize a write", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.humanReadErr = errors.New(errPlatformRoleMissing.Error())
		}, wantError: true},
		{name: "a failed role lookup cannot authorize a write", setup: func(f *platformActivationFixture) {
			startsMissing(f)
			f.humanReadErr = endpointErr
		}, wantError: true},
		{name: "absence with role data cannot authorize a write", setup: func(f *platformActivationFixture) {
			f.humanReadErr = errPlatformRoleMissing
		}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlatformActivationFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			err := activatePlatformLogin(t.Context(), f.read, f.write, f.ca, activationFixtureClient)
			if (err != nil) != tc.wantError {
				t.Fatalf("unexpected activation result: %v", err)
			}
			want := slices.Clone(activationFixturePaths)
			if tc.wantWrite {
				want = append(want, "write auth/iori-kind/role/kaname", "read auth/iori-kind/role/kaname")
			}
			if !slices.Equal(f.calls, want) {
				t.Fatalf("unexpected activation operations: %v", f.calls)
			}
		})
	}
}

func TestActivatePlatformLoginRejectsTrustAndWorkloadDrift(t *testing.T) {
	for _, tc := range []struct {
		name  string
		path  string
		field string
		value any
	}{
		{"different issuer", "auth/iori-kind/config", "bound_issuer", "https://elsewhere.example"},
		{"different public CA", "auth/iori-kind/config", "jwks_ca_pem", "foreign certificate"},
		{"different JWKS URL", "auth/iori-workload/config", "jwks_url", "https://elsewhere.example/jwks"},
		{"other signing algorithm", "auth/iori-workload/config", "jwt_supported_algs", []string{"ES256", "RS256"}},
		{"default role enabled", "auth/iori-workload/config", "default_role", "kaname"},
		{"alternate trust", "auth/iori-kind/config", "jwt_validation_pubkeys", []string{"other public key"}},
		{"alternate provider", "auth/iori-workload/config", "provider_config", map[string]any{"provider": "other"}},
		{"override TLS names", "auth/iori-workload/config", "override_allowed_server_names", []string{"elsewhere.example"}},
		{"extra workload audience", platformWorkloadRolePath, "bound_audiences", []string{platformLoginOrigin + "/workload", "another"}},
		{"glob claims", platformWorkloadRolePath, "bound_claims_type", "glob"},
		{"unexpected workload principal", platformWorkloadRolePath, "bound_claims", map[string]string{"kaname_principal_type": "user"}},
		{"extra token policy", platformWorkloadRolePath, "token_policies", []string{"iori-workload-v1-{{.kaname_sa_key_id}}", "other"}},
		{"looser token lifetime", platformWorkloadRolePath, "token_ttl", 6},
		{"string instead of GET duration", platformWorkloadRolePath, "token_ttl", "5s"},
		{"fractional GET duration", platformWorkloadRolePath, "token_ttl", json.Number("5.0")},
		{"missing workload role setting", platformWorkloadRolePath, "token_no_default_policy", nil},
		{"additional claim mapping", platformWorkloadRolePath, "claim_mappings", map[string]string{"sub": "metadata"}},
		{"oidc token metadata", platformWorkloadRolePath, "oauth2_metadata", []string{"access_token"}},
		{"unknown role field", platformWorkloadRolePath, "future_role_setting", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlatformActivationFixture(t)
			delete(f.data, platformHumanRolePath)
			if tc.value == nil {
				delete(f.data[tc.path], tc.field)
			} else {
				f.data[tc.path][tc.field] = tc.value
			}
			if err := activatePlatformLogin(t.Context(), f.read, f.write, f.ca, activationFixtureClient); err == nil {
				t.Fatal("activation accepted profile drift")
			}
			if slices.Contains(f.calls, "read auth/iori-kind/role/kaname") || slices.Contains(f.calls, "write auth/iori-kind/role/kaname") {
				t.Fatalf("activation advanced past mismatched prerequisites: %v", f.calls)
			}
		})
	}
}

func TestActivatePlatformLoginRejectsInvalidReceiptBeforeRequests(t *testing.T) {
	f := newPlatformActivationFixture(t)
	if err := activatePlatformLogin(t.Context(), f.read, f.write, f.ca, "foreign-client-id"); err == nil || len(f.calls) != 0 {
		t.Fatal("activation proceeded without an exact Kaname OAuth client ID")
	}
	if err := activatePlatformLogin(t.Context(), f.read, f.write, "malformed CA", activationFixtureClient); err == nil || len(f.calls) != 0 {
		t.Fatal("activation proceeded without the Kaname CA")
	}
}

type platformActivationFixture struct {
	t             *testing.T
	ca            string
	data          map[string]map[string]any
	writtenRole   map[string]any
	humanReadErr  error
	writeErr      error
	confirmWrite  bool
	mutateRequest bool
	calls         []string
}

func newPlatformActivationFixture(t *testing.T) *platformActivationFixture {
	t.Helper()
	ca := platformLoginTestCA(t)
	config := map[string]any{
		"bound_issuer": platformLoginIssuer, "default_role": "", "jwks_ca_pem": ca, "jwks_url": platformLoginJWKS,
		"jwt_supported_algs": []string{"ES256"}, "status": "valid", "namespace_in_state": true,
		"oidc_discovery_url": "", "oidc_discovery_ca_pem": "", "oidc_client_id": "", "oidc_response_mode": "",
		"oidc_response_types": nil, "jwt_validation_pubkeys": nil, "provider_config": map[string]any{},
		"override_allowed_server_names": []string{},
	}
	base := map[string]any{
		"role_type": "jwt", "bound_claims_type": "string", "bound_subject": "", "groups_claim": "",
		"user_claim_json_pointer": false, "verbose_oidc_logging": false, "oidc_disable_confirmation": false,
		"token_type": "service", "token_no_default_policy": true, "token_policies_template_claims": true,
		"token_ttl": 5, "token_max_ttl": json.Number("5"), "token_explicit_max_ttl": float64(5), "token_period": 0,
		"not_before_leeway": -1, "expiration_leeway": json.Number("-1"), "clock_skew_leeway": int64(-1),
		"callback_mode": "client", "max_age": 0, "token_num_uses": 0, "token_strictly_bind_ip": false,
		"token_bound_cidrs": []any{}, "claim_mappings": nil, "oauth2_metadata": nil, "allowed_redirect_uris": nil, "oidc_scopes": nil,
	}
	workload := maps.Clone(base)
	workload["bound_audiences"] = []any{platformLoginOrigin + "/workload"}
	workload["bound_claims"] = map[string]string{"kaname_principal_type": "service_account"}
	workload["token_policies"] = []any{"iori-workload-v1-{{.kaname_sa_key_id}}"}
	workload["user_claim"] = "kaname_sa_key_id"
	human := maps.Clone(base)
	human["bound_audiences"] = []string{platformLoginOrigin}
	human["bound_claims"] = map[string]any{"client_id": activationFixtureClient, "kaname_principal_type": "user"}
	human["token_policies"] = []string{fmt.Sprintf("iori-human-v1-%x-{{.sub}}", sha256.Sum256([]byte("iori-mvp")))}
	human["user_claim"] = "sub"
	workloadConfig := maps.Clone(config)
	workloadConfig["status"] = "invalid"
	return &platformActivationFixture{t: t, ca: ca, confirmWrite: true, writtenRole: maps.Clone(human), data: map[string]map[string]any{
		"auth/iori-kind/config": config, "auth/iori-workload/config": workloadConfig,
		platformWorkloadRolePath: workload, platformHumanRolePath: human,
	}}
}

func (f *platformActivationFixture) read(_ context.Context, path string) (map[string]any, error) {
	f.calls = append(f.calls, "read "+path)
	data := f.data[path]
	if path == platformHumanRolePath {
		if f.humanReadErr != nil {
			return data, f.humanReadErr
		}
		if data == nil {
			return nil, fmt.Errorf("fixture role read: %w", errPlatformRoleMissing)
		}
	}
	return data, nil
}

func (f *platformActivationFixture) write(_ context.Context, path string, data map[string]any) error {
	f.t.Helper()
	f.calls = append(f.calls, "write "+path)
	want, err := platformHumanRole(activationFixtureClient)
	if err != nil || path != platformHumanRolePath || !reflect.DeepEqual(data, want) {
		f.t.Error("activation wrote outside the Vault OAuth role contract")
		return errors.New("fixture rejected unexpected JWT role")
	}
	if f.mutateRequest {
		claims := data["bound_claims"].(map[string]any)
		claims["client_id"] = "oic-00000000000000000"
		f.writtenRole["bound_claims"] = claims
	}
	if f.confirmWrite {
		f.data[path] = f.writtenRole
	}
	return f.writeErr
}

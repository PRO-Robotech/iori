// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureBindingIssuerToken  = "hvs.owner-issuer-fixture"
	fixtureBindingIssuerRole   = "d5-exact-subkeys"
	fixtureBindingIssuerPolicy = "d5-exact-policy"
	fixtureBindingCreateReply  = `{"request_id":"f00341c1-fad5-f6e6-13fd-235617f858a1","lease_id":"","lease_duration":0,"renewable":false,"data":null,"warnings":null,"wrap_info":null,"mount_type":"token",` +
		`"auth":{"client_token":"` + fixtureMetadataToken + `","accessor":"one-use-accessor","policies":["` + fixtureBindingIssuerPolicy + `"],"token_policies":["` + fixtureBindingIssuerPolicy + `"],"identity_policies":[],"entity_id":"","token_type":"service","metadata":null,"lease_duration":15,"renewable":false,"orphan":true,"num_uses":1,"mfa_requirement":null}}`
)

func TestOpenBaoBindingIssuerMintsSingleUseForExactNativeObserver(t *testing.T) {
	t.Run("shared namespace", func(t *testing.T) { checkOpenBaoBindingIssuerAndObserver(t, false, 0) })
	t.Run("environment namespace", func(t *testing.T) { checkOpenBaoBindingIssuerAndObserver(t, true, 0) })
	t.Run("environment namespace with a five-second role cap", func(t *testing.T) {
		checkOpenBaoBindingIssuerAndObserver(t, true, OpenBaoScopedBindingMetadataTokenTTL)
	})
}

func checkOpenBaoBindingIssuerAndObserver(t *testing.T, scoped bool, roleMaxTTL time.Duration) {
	t.Helper()
	var expected atomic.Pointer[OpenBaoBindingIssuerEnrollment]
	var order atomic.Int32
	configuredTTL := 30 * time.Second
	if scoped {
		configuredTTL = 20 * time.Second
	}
	ttl, explicitTTL := configuredTTL, configuredTTL.String()
	response := fixtureBindingCreateReply
	if roleMaxTTL != 0 {
		ttl, explicitTTL = roleMaxTTL, ""
		response = strings.Replace(response, `"lease_duration":15`, `"lease_duration":5`, 1)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enrollment := expected.Load()
		stage := order.Add(1)
		if enrollment == nil || r.Header.Get("X-Vault-Namespace") != enrollment.Read.Vault.Namespace ||
			r.Header.Get("X-Vault-No-Request-Forwarding") != "true" || r.Header.Get("Authorization") != "" {
			t.Error("native request deviated from the exact installed scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch stage {
		case 3:
			raw, err := io.ReadAll(r.Body)
			var want any = openBaoBindingCreateRequest{Policies: []string{enrollment.Policy}, TTL: ttl.String(), ExplicitMaxTTL: explicitTTL, Type: "service",
				NumUses: 1, Renewable: false, NoDefaultPolicy: true}
			if roleMaxTTL != 0 {
				want = openBaoScopedBindingCreateRequest{Policies: enrollment.Policy, TTL: ttl.String(),
					Type: "service", NumUses: "1", Renewable: "false", NoDefaultPolicy: "true"}
			}
			expectedJSON, encodeErr := json.Marshal(want)
			var wire map[string]json.RawMessage
			if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/"+openBaoBindingCreatePath+enrollment.Role ||
				r.Header.Get("X-Vault-Token") != fixtureBindingIssuerToken || err != nil || encodeErr != nil || !bytes.Equal(raw, expectedJSON) ||
				json.Unmarshal(raw, &wire) != nil || (wire["explicit_max_ttl"] == nil) != (roleMaxTTL != 0) {
				t.Error("issuer did not request the exact role and single-use bounded credential")
			}
			_, _ = w.Write([]byte(response))
		case 4:
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/v1/"+enrollment.Read.Path+"?version=1" ||
				r.Header.Get("X-Vault-Token") != fixtureMetadataToken {
				t.Error("observer did not present the minted credential on the exact KV v2 subkeys query")
			}
			_, _ = w.Write([]byte(nativeOpenBaoSubkeys("1", "", false, `{"ca":null,"dsn":null}`)))
		default:
			t.Errorf("unexpected native request at stage %d", stage)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	cfg, observation, publication := openBaoBindingIssuerFixture(server)
	entry := cfg.Enrollments[0]
	verify, credential := cfg.VerifyEnrollment, cfg.Credential
	cfg.VerifyEnrollment = func(ctx context.Context, got OpenBaoBindingIssuerEnrollment) (time.Time, error) {
		if order.Add(1) != 1 || got != entry {
			t.Fatal("the verifier did not receive the exact enrolled read before issuance")
		}
		return verify(ctx, got)
	}
	if scoped {
		cfg.EnvironmentScoped, observation.EnvironmentScoped = true, true
		cfg.Vault.Namespace = cfg.Scope.openBaoNamespace()
		cfg.TokenTTL = configuredTTL
		entry.Read.Vault, observation.Vault, publication.Vault = cfg.Vault, cfg.Vault, cfg.Vault
		cfg.Enrollments[0] = entry
		publication.Enrollment = fixtureOpenBaoEnrollment()
		cfg.VerifyEnrollment = nil
		cfg.VerifyReadEnrollment = func(_ context.Context, got OpenBaoBindingIssuerEnrollment) (OpenBaoBindingReadEvidence, error) {
			if order.Add(1) != 1 || got != entry {
				t.Fatal("independent witness verification did not precede issuance")
			}
			now := time.Now()
			return OpenBaoBindingReadEvidence{Read: got.Read, Enrollment: publication.Enrollment, MeasuredAt: now,
				ValidUntil: now.Add(29 * time.Second), TokenExplicitMaxTTL: roleMaxTTL}, nil
		}
	}
	expected.Store(&entry)
	cfg.Credential = func(ctx context.Context, got OpenBaoBindingIssuerEnrollment) (OpenBaoBindingIssuerCredential, error) {
		if order.Add(1) != 2 || got != entry {
			t.Fatal("the parent credential was requested without independent verification")
		}
		return credential(ctx, got)
	}
	var err error
	observation.Issue, err = NewOpenBaoBindingIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	observe, err := NewOpenBaoDatabaseBindingObserver(observation)
	if err != nil {
		t.Fatal(err)
	}
	got, err := observe(t.Context(), publication)
	if err != nil || order.Load() != 4 || !slices.Equal(got.Fields, []string{"ca", "dsn"}) ||
		got.Reference != publication.Binding.Reference || got.Enrollment != publication.Enrollment || !got.MeasuredAt.Before(got.ExpiresAt) {
		t.Fatalf("exact issuer/observer chain failed: fields %v, stage %d, error %v", got.Fields, order.Load(), err)
	}
}

func TestOpenBaoBindingIssuerRejectsEscapedScopeOrUnverifiedEnrollment(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()
	for _, tc := range []struct {
		name   string
		read   func(*OpenBaoBindingRead)
		cfg    func(*OpenBaoBindingIssuerConfig)
		parent func(*OpenBaoBindingIssuerCredential)
	}{
		{name: "cross Environment", read: func(r *OpenBaoBindingRead) { r.Scope.Address.EnvironmentID = "ien-00000000000000002" }},
		{name: "case changed in origin", read: func(r *OpenBaoBindingRead) { r.Vault.Origin = strings.ToUpper(r.Vault.Origin) }},
		{name: "different namespace", read: func(r *OpenBaoBindingRead) { r.Vault.Namespace += "/other" }},
		{name: "nonnative route", read: func(r *OpenBaoBindingRead) { r.Path = strings.Replace(r.Path, "/subkeys/", "/data/", 1) }},
		{name: "different native path", read: func(r *OpenBaoBindingRead) { r.Path = strings.Replace(r.Path, "/staging/", "/other/", 1) }},
		{name: "different version", read: func(r *OpenBaoBindingRead) { r.Version = "2" }},
		{name: "failed enrollment readback", cfg: func(c *OpenBaoBindingIssuerConfig) {
			c.VerifyEnrollment = func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error) {
				return time.Time{}, ErrUnavailable
			}
		}},
		{name: "expired verified enrollment", cfg: func(c *OpenBaoBindingIssuerConfig) {
			c.VerifyEnrollment = func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error) { return time.Unix(10, 0), nil }
		}},
		{name: "short enrollment cannot cover native lease", cfg: func(c *OpenBaoBindingIssuerConfig) {
			c.VerifyEnrollment = func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error) {
				return time.Now().Add(time.Second), nil
			}
		}},
		{name: "parent native route mismatch", parent: func(c *OpenBaoBindingIssuerCredential) { c.Path = "auth/token/create" }},
		{name: "parent namespace mismatch", parent: func(c *OpenBaoBindingIssuerCredential) { c.Vault.Namespace = "" }},
		{name: "expired parent", parent: func(c *OpenBaoBindingIssuerCredential) { c.ExpiresAt = time.Time{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := openBaoBindingIssuerFixture(server)
			read := cfg.Enrollments[0].Read
			if tc.read != nil {
				tc.read(&read)
				cfg.VerifyEnrollment = func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error) {
					t.Fatal("foreign scope reached independent enrollment authority")
					return time.Time{}, nil
				}
			}
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			if tc.parent != nil {
				credential := cfg.Credential
				cfg.Credential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingIssuerCredential, error) {
					parent, err := credential(ctx, entry)
					tc.parent(&parent)
					return parent, err
				}
			}
			issue, err := NewOpenBaoBindingIssuer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := issue(t.Context(), read); !errors.Is(err, ErrUnavailable) || got != (OpenBaoBindingCredential{}) || requests.Load() != 0 {
				t.Fatal("foreign, uncertain or expired enrollment reached native issuance")
			}
		})
	}
}

func TestOpenBaoBindingIssuerRejectsRedirectsAndServerKeyMismatch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/v1/foreign" {
			t.Error("issuer followed a redirection")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/v1/foreign", http.StatusSeeOther)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	for _, badPin := range []bool{true, false} {
		cfg, _, _ := openBaoBindingIssuerFixture(server)
		wantRequests := int32(1)
		if badPin {
			cfg.ServerSPKISHA256[0] ^= 1
			wantRequests = 0
		}
		issue, err := NewOpenBaoBindingIssuer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := issue(t.Context(), cfg.Enrollments[0].Read); !errors.Is(err, ErrUnavailable) || got.Token != "" || requests.Load() != wantRequests {
			t.Fatal("issuer accepted a redirect or an unpinned TLS peer")
		}
	}
}

func TestOpenBaoBindingIssuerRejectsUnsafeNativeConfiguration(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	for _, tc := range []struct {
		name   string
		change func(*OpenBaoBindingIssuerConfig)
	}{
		{name: "missing independent verification", change: func(c *OpenBaoBindingIssuerConfig) { c.VerifyEnrollment = nil }},
		{name: "excessive token TTL", change: func(c *OpenBaoBindingIssuerConfig) { c.TokenTTL = 31 * time.Second }},
		{name: "unrestricted policy", change: func(c *OpenBaoBindingIssuerConfig) { c.Enrollments[0].Policy = "root" }},
		{name: "default policy", change: func(c *OpenBaoBindingIssuerConfig) { c.Enrollments[0].Policy = "default" }},
		{name: "nonliteral role", change: func(c *OpenBaoBindingIssuerConfig) { c.Enrollments[0].Role = "other/*" }},
		{name: "wildcard subkeys path", change: func(c *OpenBaoBindingIssuerConfig) { c.Enrollments[0].Read.Path += "*" }},
		{name: "version other than one", change: func(c *OpenBaoBindingIssuerConfig) { c.Enrollments[0].Read.Version = "2" }},
		{name: "reused role", change: func(c *OpenBaoBindingIssuerConfig) {
			entry := c.Enrollments[0]
			entry.Read.Path = path.Join(path.Dir(entry.Read.Path), "db-"+strings.Repeat("0", 64))
			entry.Policy = "other-policy"
			c.Enrollments = append(c.Enrollments, entry)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := openBaoBindingIssuerFixture(server)
			tc.change(&cfg)
			if issue, err := NewOpenBaoBindingIssuer(cfg); issue != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal("issuer accepted unsafe configuration")
			}
		})
	}
}

func TestOpenBaoBindingIssuerRejectsUnboundedOrAmbiguousNativeTokens(t *testing.T) {
	for _, tc := range []struct{ name, field, replacement string }{
		{"TTL exceeds request", `"lease_duration":15`, `"lease_duration":31`},
		{"fractional TTL", `"lease_duration":15`, `"lease_duration":15.0`},
		{"default policy", `"policies":["d5-exact-policy"]`, `"policies":["d5-exact-policy","default"]`},
		{"different token policy", `"token_policies":["d5-exact-policy"]`, `"token_policies":["different"]`},
		{"identity policy", `"identity_policies":[]`, `"identity_policies":["ambient"]`},
		{"identity attached", `"entity_id":""`, `"entity_id":"not-expected"`},
		{"renewable", `"lease_duration":15,"renewable":false`, `"lease_duration":15,"renewable":true`},
		{"parented", `"orphan":true`, `"orphan":false`},
		{"unlimited uses", `"num_uses":1`, `"num_uses":0`},
		{"duplicate uses", `"num_uses":1`, `"num_uses":1,"num_uses":1`},
		{"unknown auth field", `"num_uses":1`, `"num_uses":1,"extra":"value"`},
		{"missing token role policy warning", `"warnings":null`, `"warnings":["Policy does not exist"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(strings.Replace(fixtureBindingCreateReply, tc.field, tc.replacement, 1))
			if token, ttl := decodeOpenBaoBindingToken(raw, fixtureBindingIssuerPolicy, 30*time.Second); token != "" || ttl != 0 {
				t.Fatal("native reply bypassed issuance constraints")
			}
		})
	}
}

func openBaoBindingIssuerFixture(server *httptest.Server) (OpenBaoBindingIssuerConfig, OpenBaoDatabaseBindingConfig, Publication) {
	observer, publication := openBaoBindingFixture(server)
	read := OpenBaoBindingRead{Scope: observer.Scope, Vault: observer.Vault,
		Path: strings.Replace(publication.Binding.Reference.Path, "/data/", "/subkeys/", 1), Version: "1"}
	return OpenBaoBindingIssuerConfig{Scope: observer.Scope, Vault: observer.Vault, VaultPathPrefix: observer.VaultPathPrefix,
		RootCAs: observer.RootCAs, ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: 3 * time.Second,
		TokenTTL: 30 * time.Second, Enrollments: []OpenBaoBindingIssuerEnrollment{{Read: read, Role: fixtureBindingIssuerRole, Policy: fixtureBindingIssuerPolicy}},
		Credential: func(_ context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingIssuerCredential, error) {
			return OpenBaoBindingIssuerCredential{Vault: entry.Read.Vault, Path: openBaoBindingCreatePath + entry.Role,
				Token: fixtureBindingIssuerToken, ExpiresAt: time.Now().Add(time.Minute)}, nil
		},
		VerifyEnrollment: func(context.Context, OpenBaoBindingIssuerEnrollment) (time.Time, error) {
			return time.Now().Add(time.Minute), nil
		},
	}, observer, publication
}

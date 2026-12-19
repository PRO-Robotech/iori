// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

const (
	fixtureFenceGeneration    = "9a7aadee-505e-411e-9f68-d38ec0b600a7"
	fixtureFenceMountAccessor = "kv_5f34f563"
	fixtureFenceMountToken    = "hvs.mount-read-fixture"
)

func TestScopedOpenBaoBindingFenceConfirmsNativeNamespaceAndMount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(path string, data map[string]any, namespaceReads int)
	}{
		{name: "exact native enrollment"},
		{name: "missing native namespace identity", change: func(path string, data map[string]any, _ int) {
			if path == "sys/namespaces/" {
				delete(data, "id")
			}
		}},
		{name: "namespace re-created after lease", change: func(path string, data map[string]any, reads int) {
			if path == "sys/namespaces/" && reads == 2 {
				data["id"] = "replacement"
			}
		}},
		{name: "namespace generation changed", change: func(path string, data map[string]any, _ int) {
			if path == "sys/namespaces/" {
				data["custom_metadata"] = map[string]string{"iori_database_generation": effectTestUID(140)}
			}
		}},
		{name: "mount re-created", change: func(path string, data map[string]any, _ int) {
			if path == openBaoBindingMountReadPath {
				data["accessor"] = "kv_replacement"
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var nsReads atomic.Int32
			cfg, key, reads := openBaoBindingFenceFixture(t, func(path string, data map[string]any) int {
				if path == "sys/namespaces/" {
					nsReads.Add(1)
				}
				if tc.change != nil {
					tc.change(path, data, int(nsReads.Load()))
				}
				return http.StatusOK
			}, true)
			pin := fixtureOpenBaoEnrollment()
			entry := cfg.Enrollments[0].Enrollment
			cfg.ReadLease = func(_ context.Context, request OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error) {
				if request.NamespaceID != pin.NamespaceID || request.Enrollment.Enrollment.Read != entry.Read || request.Generation != pin.Generation {
					t.Fatal("lease challenge did not bind the observed enrollment and the exact native read")
				}
				return signOpenBaoBindingFence(t, key, openBaoBindingFenceLease(request)), nil
			}
			fence, err := NewOpenBaoBindingFence(cfg)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := fence.VerifyReadEnrollment(t.Context(), entry)
			if tc.change == nil {
				if err != nil || evidence.Enrollment != pin || evidence.Read != entry.Read || reads.Load() != 5 {
					t.Fatalf("native verification did not bind the exact incarnation: %+v, %v (%d reads)", evidence, err, reads.Load())
				}
			} else if !errors.Is(err, ErrUnavailable) || evidence != (OpenBaoBindingReadEvidence{}) {
				t.Fatalf("native metadata mismatch yielded an enrollment witness: %+v, %v", evidence, err)
			}
		})
	}
}

func TestOpenBaoBindingFenceVerifiesInstalledFactsAndCannotReplay(t *testing.T) {
	cfg, key, calls := openBaoBindingFenceFixture(t, nil)
	entry := cfg.Enrollments[0].Enrollment
	var previous OpenBaoBindingSignedFenceLease
	cfg.ReadLease = func(_ context.Context, request OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error) {
		if previous.Lease.Request.Challenge == request.Challenge {
			t.Fatal("reused proof challenge")
		}
		if !previous.Lease.ValidUntil.IsZero() {
			return previous, nil
		}
		if request.Generation != cfg.Generation || request.ServerSPKISHA256 != cfg.Reader.ServerSPKISHA256 ||
			request.MountAccessor != cfg.MountAccessor || request.Enrollment.Enrollment != entry ||
			!request.Enrollment.PolicyExpiresAt.Equal(cfg.Enrollments[0].PolicyExpiresAt) {
			t.Fatal("proof request changed the installed enrollment")
		}
		lease := openBaoBindingFenceLease(request)
		previous = signOpenBaoBindingFence(t, key, lease)
		return previous, nil
	}
	fence, err := NewOpenBaoBindingFence(cfg)
	if err != nil {
		t.Fatal(err)
	}
	clear(cfg.LeasePublicKey)
	foreign := entry
	foreign.Read.Scope.InstallationID = "another-installation"
	if until, err := fence.VerifyEnrollment(t.Context(), foreign); !errors.Is(err, ErrUnavailable) || !until.IsZero() ||
		!previous.Lease.ValidUntil.IsZero() || calls.Load() != 0 {
		t.Fatal("unknown enrollment reached the authority or yielded a deadline")
	}
	until, err := fence.VerifyEnrollment(t.Context(), entry)
	if err != nil || !until.Equal(previous.Lease.ValidUntil) || calls.Load() != 3 {
		t.Fatalf("exact active enrollment failed: %v, native reads %d", err, calls.Load())
	}
	if until, err := fence.VerifyEnrollment(t.Context(), entry); !errors.Is(err, ErrUnavailable) || !until.IsZero() || calls.Load() != 3 {
		t.Fatal("old signature was accepted for another challenge")
	}
}

func TestOpenBaoBindingFenceRejectsUntrustedLeaseBeforeNativeReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*OpenBaoBindingFenceLease)
	}{
		{"another generation", func(l *OpenBaoBindingFenceLease) { l.Request.Generation = "79b56839-5a98-4d3a-8761-19b91fa6ccca" }},
		{"another challenge", func(l *OpenBaoBindingFenceLease) { l.Request.Challenge[0] ^= 1 }},
		{"another server key", func(l *OpenBaoBindingFenceLease) { l.Request.ServerSPKISHA256[0] ^= 1 }},
		{"another mount identity", func(l *OpenBaoBindingFenceLease) { l.Request.MountAccessor = "kv_other" }},
		{"another namespace", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.Enrollment.Read.Vault.Namespace = "other" }},
		{"another role", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.Enrollment.Role = "other" }},
		{"another policy", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.Enrollment.Policy = "other" }},
		{"equivocated policy version", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.PolicyVersion++ }},
		{"equivocated role TTL", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.TokenExplicitMaxTTL -= time.Second }},
		{"equivocated policy expiration", func(l *OpenBaoBindingFenceLease) { l.Request.Enrollment.PolicyExpiresAt = time.Time{} }},
		{"stale issue time", func(l *OpenBaoBindingFenceLease) { l.IssuedAt = l.IssuedAt.Add(-time.Second) }},
		{"future issue time", func(l *OpenBaoBindingFenceLease) { l.IssuedAt = l.IssuedAt.Add(time.Minute) }},
		{"expired", func(l *OpenBaoBindingFenceLease) { l.ValidUntil = l.IssuedAt }},
		{"too long", func(l *OpenBaoBindingFenceLease) { l.ValidUntil = l.IssuedAt.Add(31 * time.Second) }},
		{"after planned policy expiration", func(l *OpenBaoBindingFenceLease) { l.ValidUntil = l.IssuedAt.Add(30 * time.Second) }},
		{"invalid signature", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, key, calls := openBaoBindingFenceFixture(t, nil)
			cfg.ReadLease = func(_ context.Context, request OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error) {
				lease := openBaoBindingFenceLease(request)
				if tc.change != nil {
					tc.change(&lease)
				}
				signed := signOpenBaoBindingFence(t, key, lease)
				if tc.change == nil {
					signed.Signature[0] ^= 1
				}
				return signed, nil
			}
			fence, err := NewOpenBaoBindingFence(cfg)
			if err != nil {
				t.Fatal(err)
			}
			until, err := fence.VerifyEnrollment(t.Context(), cfg.Enrollments[0].Enrollment)
			if !errors.Is(err, ErrUnavailable) || !until.IsZero() || calls.Load() != 0 {
				t.Fatal("untrusted witness reached OpenBao or conferred a deadline")
			}
		})
	}
}

func TestOpenBaoBindingFenceRejectsNativeDriftAndWithdrawnAccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		change func(map[string]any)
		calls  int32
	}{
		{"changed role TTL", openBaoBindingRoleReadPath, func(data map[string]any) { data["token_explicit_max_ttl"] = 29 }, 2},
		{"different ACL", openBaoBindingPolicyReadPath, func(data map[string]any) { data["policy"] = `path "*" { capabilities = ["read"] }` }, 2},
		{"changed policy version", openBaoBindingPolicyReadPath, func(data map[string]any) { data["version"] = 4 }, 2},
		{"changed policy expiration", openBaoBindingPolicyReadPath, func(data map[string]any) { delete(data, "expiration") }, 2},
		{"different mount", openBaoBindingMountReadPath, func(data map[string]any) { data["accessor"] = "kv_other" }, 3},
		{"different mount version", openBaoBindingMountReadPath, func(data map[string]any) { data["options"] = map[string]string{"version": "1"} }, 3},
		{"revoked read credential", openBaoBindingRoleReadPath, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, calls := openBaoBindingFenceFixture(t, func(path string, data map[string]any) int {
				if path != tc.path {
					return http.StatusOK
				}
				if tc.change == nil {
					return http.StatusForbidden
				}
				tc.change(data)
				return http.StatusOK
			})
			fence, err := NewOpenBaoBindingFence(cfg)
			if err != nil {
				t.Fatal(err)
			}
			until, err := fence.VerifyEnrollment(t.Context(), cfg.Enrollments[0].Enrollment)
			if !errors.Is(err, ErrUnavailable) || !until.IsZero() || calls.Load() != tc.calls {
				t.Fatalf("native change yielded a deadline or wrong read count: %v, %d", err, calls.Load())
			}
		})
	}
}

func TestOpenBaoBindingFenceRequiresSeparateMountReadCredential(t *testing.T) {
	cfg, _, calls := openBaoBindingFenceFixture(t, nil)
	readCredential := cfg.Reader.ReadCredential
	cfg.Reader.ReadCredential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, path string) (OpenBaoBindingEnrollmentCredential, error) {
		credential, err := readCredential(ctx, entry, path)
		if path == openBaoBindingMountReadPath+entry.Read.Vault.KVMount {
			credential.Token = fixtureEnrollmentRoleToken
		}
		return credential, err
	}
	fence, err := NewOpenBaoBindingFence(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := fence.VerifyEnrollment(t.Context(), cfg.Enrollments[0].Enrollment); !errors.Is(err, ErrUnavailable) ||
		!until.IsZero() || calls.Load() != 2 {
		t.Fatal("reused native bearer reached mount read")
	}
}

func openBaoBindingFenceFixture(t *testing.T, outcome func(string, map[string]any) int, environment ...bool) (OpenBaoBindingFenceConfig, ed25519.PrivateKey, *atomic.Int32) {
	t.Helper()
	scoped := len(environment) == 1 && environment[0]
	expiry := time.Now().UTC().Add(25 * time.Second)
	var expected atomic.Pointer[OpenBaoBindingIssuerEnrollment]
	var calls, namespaceTokens atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entry := expected.Load()
		if entry == nil || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("X-Vault-No-Request-Forwarding") != "true" {
			t.Error("fence reader escaped exact namespace or method")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		path, token, mountType := "", "", "system"
		var data map[string]any
		headerNamespace := entry.Read.Vault.Namespace
		child := strings.TrimPrefix(headerNamespace, databaseidentity.OpenBaoParentNamespace+"/")
		switch r.URL.EscapedPath() {
		case "/v1/" + openBaoBindingRoleReadPath + entry.Role:
			path, token, mountType = openBaoBindingRoleReadPath, fixtureEnrollmentRoleToken, "token"
			data = fixtureMetadataRole(*entry)
		case "/v1/" + openBaoBindingPolicyReadPath + entry.Policy:
			path, token = openBaoBindingPolicyReadPath, fixtureEnrollmentPolicyToken
			data = fixtureMetadataPolicy(*entry)
			data["expiration"] = expiry.Format(time.RFC3339Nano)
		case "/v1/" + openBaoBindingMountReadPath + entry.Read.Vault.KVMount:
			path, token = openBaoBindingMountReadPath, fixtureFenceMountToken
			data = map[string]any{"accessor": fixtureFenceMountAccessor, "type": "kv", "local": false, "options": map[string]string{"version": "2"}}
		case "/v1/sys/namespaces/" + child:
			if scoped {
				path = "sys/namespaces/"
				token = fmt.Sprintf("hvs.namespace-%d", namespaceTokens.Load())
				headerNamespace = databaseidentity.OpenBaoParentNamespace
				data = map[string]any{"id": fixtureOpenBaoEnrollment().NamespaceID, "path": entry.Read.Vault.Namespace + "/",
					"locked": false, "tainted": false, "custom_metadata": map[string]string{"iori_database_generation": fixtureFenceGeneration}}
			}
		}
		if path == "" || r.Header.Get("X-Vault-Token") != token || r.Header.Get("X-Vault-Namespace") != headerNamespace {
			t.Error("fence reader used an unenrolled credential or native path")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if outcome != nil {
			if status := outcome(path, data); status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
		}
		writeOpenBaoEnrollmentFixture(t, w, data, mountType, mountType == "system")
	}))
	t.Cleanup(server.Close)
	reader := openBaoBindingEnrollmentFixture(server)
	entry := reader.Enrollments[0]
	if scoped {
		reader.Vault.Namespace = reader.Scope.openBaoNamespace()
		entry.Read.Vault = reader.Vault
		reader.Enrollments[0] = entry
	}
	expected.Store(&entry)
	credential := reader.ReadCredential
	reader.ReadCredential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, path string) (OpenBaoBindingEnrollmentCredential, error) {
		c, err := credential(ctx, entry, path)
		c.ExpiresAt = time.Now().Add(5 * time.Second)
		if path == openBaoBindingMountReadPath+entry.Read.Vault.KVMount {
			c.Token = fixtureFenceMountToken
		}
		if scoped && strings.HasPrefix(path, "sys/namespaces/") {
			c.Vault.Namespace = databaseidentity.OpenBaoParentNamespace
			c.Token = fmt.Sprintf("hvs.namespace-%d", namespaceTokens.Add(1))
		}
		return c, err
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := OpenBaoBindingFenceConfig{Reader: reader, EnvironmentScoped: scoped, Generation: fixtureFenceGeneration, MountAccessor: fixtureFenceMountAccessor,
		LeasePublicKey: public, Enrollments: []OpenBaoBindingFenceEnrollment{{
			Enrollment: entry, PolicyVersion: 3, PolicyExpiresAt: expiry, TokenExplicitMaxTTL: 30 * time.Second,
		}}}
	cfg.ReadLease = func(_ context.Context, request OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error) {
		return signOpenBaoBindingFence(t, key, openBaoBindingFenceLease(request)), nil
	}
	return cfg, key, &calls
}

func openBaoBindingFenceLease(request OpenBaoBindingFenceRequest) OpenBaoBindingFenceLease {
	now := time.Now().UTC()
	return OpenBaoBindingFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(15 * time.Second)}
}

func signOpenBaoBindingFence(t *testing.T, private ed25519.PrivateKey, lease OpenBaoBindingFenceLease) OpenBaoBindingSignedFenceLease {
	t.Helper()
	body, err := OpenBaoBindingFenceLeaseProofBody(lease)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(OpenBaoBindingSignedFenceLease{Lease: lease, Signature: ed25519.Sign(private, body)})
	if err != nil {
		t.Fatal(err)
	}
	var wire OpenBaoBindingSignedFenceLease
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	return wire
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

func TestOpenBaoBindingCredentialsUseExactNamedCertificateLogins(t *testing.T) {
	cfg, calls := openBaoBindingCredentialsFixture(t, nil)
	credentials, err := NewOpenBaoBindingCredentials(cfg)
	if err != nil {
		t.Fatal(err)
	}
	enrolled := cfg.Enrollments[0]
	entry := enrolled.Enrollment
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	used := make(map[string]bool)
	for _, path := range []string{openBaoBindingRoleReadPath + entry.Role, openBaoBindingPolicyReadPath + entry.Policy,
		openBaoBindingMountReadPath + entry.Read.Vault.KVMount} {
		read, err := credentials.ReadCredential(ctx, entry, path)
		if err != nil || read.Path != path || read.Vault != entry.Read.Vault || read.Token == "" || used[read.Token] ||
			!time.Now().Before(read.ExpiresAt) || !read.ExpiresAt.Equal(deadline) {
			t.Fatal("native read did not get the exact short-lived certificate credential")
		}
		used[read.Token] = true
	}
	parent, err := credentials.IssueCredential(ctx, entry)
	if err != nil || parent.Path != openBaoBindingCreatePath+entry.Role || parent.Vault != entry.Read.Vault ||
		parent.Token == "" || used[parent.Token] || !time.Now().Before(parent.ExpiresAt) || !parent.ExpiresAt.Equal(deadline) {
		t.Fatal("native issue did not get the exact dedicated certificate credential")
	}
	if read, err := credentials.ReadCredential(ctx, entry, parent.Path); !errors.Is(err, ErrUnavailable) || read.Token != "" {
		t.Fatal("issue-only credential was reachable through the reader")
	}
	foreign := entry
	foreign.Read.Vault.Namespace = "other"
	if parent, err := credentials.IssueCredential(ctx, foreign); !errors.Is(err, ErrUnavailable) || parent.Token != "" {
		t.Fatal("a different namespace reached issue")
	}
	if calls.Load() != 4 {
		t.Fatal("unexpected login or forwarded request")
	}
}

func TestOpenBaoBindingCredentialsRejectUnexpectedNativeTokens(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"different entity", func(a map[string]any) { a["entity_id"] = "a894d95d-4a25-0f35-bdf0-f0acde9e8fef" }},
		{"different certificate role", func(a map[string]any) { a["metadata"] = map[string]string{"cert_name": "other"} }},
		{"wrong certificate name", func(a map[string]any) { a["metadata"].(map[string]string)["common_name"] = "other" }},
		{"wrong policy", func(a map[string]any) { a["token_policies"] = []string{"other"} }},
		{"default policy", func(a map[string]any) { a["policies"] = []string{"default", "credential-policy-role-read"} }},
		{"identity policy", func(a map[string]any) { a["identity_policies"] = []string{"other"} }},
		{"too long", func(a map[string]any) { a["lease_duration"] = 31 }},
		{"empty lifetime", func(a map[string]any) { a["lease_duration"] = 0 }},
		{"unlimited reader", func(a map[string]any) { a["num_uses"] = 0 }},
		{"parented", func(a map[string]any) { a["orphan"] = false }},
		{"batch", func(a map[string]any) { a["token_type"] = "batch" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := openBaoBindingCredentialsFixture(t, func(_ http.ResponseWriter, _ *http.Request, response map[string]any) bool {
				tc.change(response["auth"].(map[string]any))
				return false
			})
			credentials, err := NewOpenBaoBindingCredentials(cfg)
			if err != nil {
				t.Fatal(err)
			}
			entry := cfg.Enrollments[0].Enrollment
			got, err := credentials.ReadCredential(t.Context(), entry, openBaoBindingRoleReadPath+entry.Role)
			if !errors.Is(err, ErrUnavailable) || got != (OpenBaoBindingEnrollmentCredential{}) || calls.Load() != 1 {
				t.Fatal("changed native credential escaped validation")
			}
		})
	}
}

func TestOpenBaoBindingCredentialsRejectSharedIdentities(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*OpenBaoBindingCredentialsConfig)
	}{
		{"shared cert key", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Issue.Certificate = c.MountRead.Certificate }},
		{"shared entity", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].PolicyRead.EntityID = c.MountRead.EntityID }},
		{"shared role", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Issue.Role = c.MountRead.Role }},
		{"shared policy", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Issue.Policy = c.MountRead.Policy }},
		{"underlying binding policy", func(c *OpenBaoBindingCredentialsConfig) {
			c.Enrollments[0].Issue.Policy = c.Enrollments[0].Enrollment.Policy
		}},
		{"default login policy", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Issue.Policy = "default" }},
		{"unexpected role path", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Enrollment.Role = "../scoped" }},
		{"unversioned subkeys path", func(c *OpenBaoBindingCredentialsConfig) { c.Enrollments[0].Enrollment.Read.Version = "" }},
		{"wrong login method", func(c *OpenBaoBindingCredentialsConfig) { c.AuthMount = "token" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := openBaoBindingCredentialsFixture(t, nil)
			tc.change(&cfg)
			if cred, err := NewOpenBaoBindingCredentials(cfg); !errors.Is(err, ErrInvalid) || cred != nil || calls.Load() != 0 {
				t.Fatal("invalid installation produced credentials")
			}
		})
	}
}

func TestOpenBaoBindingCredentialsPinChildIdentities(t *testing.T) {
	cfg, calls := openBaoBindingCredentialsFixture(t, nil)
	cfg.Enrollment = databaseidentity.OpenBaoEnrollment{
		Generation: "ec373f6a-9820-410f-aa38-11bca25aa6f3", NamespaceID: "namespace-a", MountAccessor: "kv_aa11",
	}
	cfg.Vault.Namespace = cfg.Scope.openBaoNamespace()
	cfg.Enrollments[0].Enrollment.Read.Vault = cfg.Vault
	entry := &cfg.Enrollments[0]
	for _, profile := range []*OpenBaoBindingCertificate{&cfg.MountRead, &entry.RoleRead, &entry.PolicyRead, &entry.Issue} {
		profile.EntityID += "." + cfg.Enrollment.NamespaceID
	}
	if _, err := NewOpenBaoBindingCredentials(cfg); err != nil {
		t.Fatalf("valid namespaced identity: %v", err)
	}
	for _, mutate := range []func(*OpenBaoBindingCredentialsConfig){
		func(c *OpenBaoBindingCredentialsConfig) {
			c.MountRead.EntityID = "ec373f6a-9820-410f-aa38-11bca25aa6f3"
		},
		func(c *OpenBaoBindingCredentialsConfig) { c.MountRead.EntityID += "." + c.Enrollment.NamespaceID },
		func(c *OpenBaoBindingCredentialsConfig) { c.Enrollment.NamespaceID = "namespace-b" },
		func(c *OpenBaoBindingCredentialsConfig) { c.Enrollment = databaseidentity.OpenBaoEnrollment{} },
		func(c *OpenBaoBindingCredentialsConfig) { c.Scope.Address.AccountID = "other" },
	} {
		changed := cfg
		mutate(&changed)
		if cred, err := NewOpenBaoBindingCredentials(changed); !errors.Is(err, ErrInvalid) || cred != nil || calls.Load() != 0 {
			t.Fatal("accepted a credential outside the pinned child namespace")
		}
	}
}

func TestOpenBaoBindingCredentialsPinServerAndRejectRedirects(t *testing.T) {
	cfg, calls := openBaoBindingCredentialsFixture(t, func(w http.ResponseWriter, req *http.Request, _ map[string]any) bool {
		http.Redirect(w, req, "/somewhere-else", http.StatusTemporaryRedirect)
		return true
	})
	changed := cfg
	changed.ServerSPKISHA256[0] ^= 1
	for i, test := range []OpenBaoBindingCredentialsConfig{changed, cfg} {
		credentials, err := NewOpenBaoBindingCredentials(test)
		if err != nil {
			t.Fatal(err)
		}
		entry := test.Enrollments[0].Enrollment
		got, err := credentials.IssueCredential(t.Context(), entry)
		if !errors.Is(err, ErrUnavailable) || got != (OpenBaoBindingIssuerCredential{}) || calls.Load() != int32(i) {
			t.Fatal("credential login did not enforce the exact TLS origin and route")
		}
	}
}

func openBaoBindingCredentialsFixture(t *testing.T, change func(http.ResponseWriter, *http.Request, map[string]any) bool) (
	OpenBaoBindingCredentialsConfig, *atomic.Int32,
) {
	t.Helper()
	profiles := make(map[string]OpenBaoBindingCertificate)
	for i, name := range []string{"mount-read", "role-read", "policy-read", "issue"} {
		profiles[name] = openBaoBindingCredentialTestCertificate(t, name, int64(i+1))
	}
	const namespace = "testing/databases"
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := calls.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/auth/db-certs/login" || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 ||
			r.Header.Get("X-Vault-Namespace") != namespace || r.Header.Get("X-Vault-No-Request-Forwarding") != "true" ||
			r.Header.Get("X-Vault-Token") != "" || r.Header.Get("Authorization") != "" {
			t.Error("request escaped the native cert-only login route")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			t.Error("native login did not select its exact cert role")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		profile, ok := profiles[body.Name]
		if !ok || !bytes.Equal(profile.Certificate.Certificate[0], r.TLS.PeerCertificates[0].Raw) {
			t.Error("wrong client cert for the selected role")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		uses := 1
		if body.Name == "issue" {
			uses = 0
		}
		auth := map[string]any{
			"client_token": fmt.Sprintf("hvs.fixture-login-%d", current), "accessor": "fixture-accessor",
			"policies": []string{profile.Policy}, "token_policies": []string{profile.Policy}, "entity_id": profile.EntityID,
			"metadata":       map[string]string{"cert_name": profile.Role, "common_name": profile.Role},
			"lease_duration": 30, "renewable": true, "token_type": "service", "orphan": true, "num_uses": uses,
		}
		reply := map[string]any{"request_id": "aff7948d-6cc1-e142-809e-07f880278757",
			"lease_id": "", "lease_duration": 0, "renewable": false, "auth": auth}
		if change != nil && change(w, r, reply) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	enrollment := openBaoBindingEnrollmentFixture(server)
	vault := enrollment.Vault
	vault.Namespace = namespace
	entry := enrollment.Enrollments[0]
	entry.Read.Vault = vault
	return OpenBaoBindingCredentialsConfig{
		Scope: enrollment.Scope, Vault: vault, VaultPathPrefix: enrollment.VaultPathPrefix, RootCAs: enrollment.RootCAs,
		ServerSPKISHA256: enrollment.ServerSPKISHA256, Timeout: time.Second, AuthMount: "db-certs", MountRead: profiles["mount-read"],
		Enrollments: []OpenBaoBindingCredentialEnrollment{{
			Enrollment: entry, RoleRead: profiles["role-read"], PolicyRead: profiles["policy-read"], Issue: profiles["issue"],
		}},
	}, &calls
}

func openBaoBindingCredentialTestCertificate(t *testing.T, name string, serial int64) OpenBaoBindingCertificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return OpenBaoBindingCertificate{Role: name, Policy: "credential-policy-" + name,
		EntityID:    fmt.Sprintf("9780ab21-18ff-42ad-8464-%012d", serial),
		Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}}
}

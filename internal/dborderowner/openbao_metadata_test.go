// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const fixtureMetadataToken = "hvs.owner-metadata-fixture"

func openBaoBindingFixture(server *httptest.Server) (OpenBaoDatabaseBindingConfig, Publication) {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	scope := Scope{InstallationID: "installation", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	vault := vaultkv.Endpoint{Origin: server.URL, KVMount: "infra/database", Namespace: "installation/infra", AuthMode: vaultkv.AuthProtectedOAuth}
	const prefix = "infra/database/data/account/staging"
	key := Key{Scope: scope, RequestID: "primary"}
	binding := Config{Scope: scope, Vault: vault, VaultPathPrefix: prefix}.expectedBinding(key)
	return OpenBaoDatabaseBindingConfig{Scope: scope, Vault: vault, VaultPathPrefix: prefix, RootCAs: roots, Timeout: 3 * time.Second},
		Publication{Key: key, Vault: vault, Binding: binding}
}

func nativeOpenBaoSubkeys(version, deletionTime string, destroyed bool, subkeys string) string {
	return fmt.Sprintf(`{"request_id":"12345","lease_id":"","lease_duration":0,"renewable":false,"auth":null,`+
		`"wrap_info":null,"warnings":null,"mount_type":"kv","data":{"metadata":{"version":%s,`+
		`"created_time":"2026-01-01T00:00:00.123456789Z","deletion_time":%q,"destroyed":%t,"custom_metadata":null},`+
		`"subkeys":%s}}`, version, deletionTime, destroyed, subkeys)
}

func TestOpenBaoDatabaseBindingObserverUsesOnlyNativeSubkeys(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		version string
		deleted bool
		destroy bool
		subkeys string
		raw     string
		fields  []string
		wantErr bool
	}{
		{name: "live exact version", status: 200, version: "1", subkeys: `{"dsn":null,"ca":null,"other":null}`, fields: []string{"ca", "dsn"}},
		{name: "definitive missing field", status: 200, version: "1", subkeys: `{"dsn":null}`, fields: []string{"dsn"}},
		{name: "soft-deleted version", status: 404, version: "1", deleted: true, subkeys: `null`},
		{name: "destroyed version", status: 404, version: "1", destroy: true, subkeys: `null`},
		{name: "ambiguous 404", status: 404, raw: `{"errors":[]}`, wantErr: true},
		{name: "contradictory 404", status: 404, version: "1", destroy: true, subkeys: `{"dsn":null}`, wantErr: true},
		{name: "different version", status: 200, version: "2", subkeys: `{"dsn":null,"ca":null}`, wantErr: true},
		{name: "different deleted version", status: 404, version: "2", destroy: true, subkeys: `null`, wantErr: true},
		{name: "destroyed 200", status: 200, version: "1", destroy: true, subkeys: `{"dsn":null,"ca":null}`, wantErr: true},
		{name: "duplicate field", status: 200, version: "1", subkeys: `{"dsn":null,"dsn":null}`, wantErr: true},
		{name: "nested field", status: 200, version: "1", subkeys: `{"dsn":{"leaf":null}}`, wantErr: true},
		{name: "unredacted field", status: 200, version: "1", subkeys: `{"dsn":"unexpected"}`, wantErr: true},
		{name: "outage", status: 503, raw: `{"errors":["unavailable"]}`, wantErr: true},
		{name: "oversized metadata", status: 200, raw: strings.Repeat(" ", maxOpenBaoMetadataBody+1), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			var expectedRequest atomic.Pointer[OpenBaoBindingRead]
			body := tc.raw
			if body == "" {
				deletion := ""
				if tc.deleted {
					deletion = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
				}
				body = nativeOpenBaoSubkeys(tc.version, deletion, tc.destroy, tc.subkeys)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				expected := expectedRequest.Load()
				if expected == nil || r.Method != http.MethodGet || r.URL.EscapedPath() != "/v1/"+expected.Path || r.URL.RawQuery != "version=1" ||
					r.Header.Get("X-Vault-Namespace") != expected.Vault.Namespace || r.Header.Get("X-Vault-Token") != fixtureMetadataToken ||
					r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-No-Request-Forwarding") == "" {
					t.Error("observer request departed from the exact pinned native metadata route")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			cfg, publication := openBaoBindingFixture(server)
			expected := OpenBaoBindingRead{Scope: cfg.Scope, Vault: cfg.Vault,
				Path: "infra/database/subkeys/account/staging/" + publication.Binding.SourceID, Version: "1"}
			expectedRequest.Store(&expected)
			credentialExpiry := time.Now().Add(2 * time.Second).UTC()
			cfg.Issue = func(_ context.Context, read OpenBaoBindingRead) (OpenBaoBindingCredential, error) {
				if read != expected {
					t.Fatal("metadata issuer requested outside the pinned binding")
				}
				return OpenBaoBindingCredential{Read: read, Token: fixtureMetadataToken, ExpiresAt: credentialExpiry}, nil
			}
			observe, err := NewOpenBaoDatabaseBindingObserver(cfg)
			if err != nil {
				t.Fatal(err)
			}
			observation, err := observe(t.Context(), publication)
			if requests.Load() != 1 {
				t.Fatalf("got %d OpenBao requests, want a single native metadata read", requests.Load())
			}
			if tc.wantErr {
				if !errors.Is(err, ErrUnavailable) || !observation.MeasuredAt.IsZero() || len(observation.Fields) != 0 {
					t.Fatal("uncertain response was presented as a verified observation")
				}
				return
			}
			if err != nil || !slices.Equal(observation.Fields, tc.fields) || observation.Reference != publication.Binding.Reference ||
				observation.Vault != cfg.Vault || !observation.MeasuredAt.Before(observation.ExpiresAt) || !observation.ExpiresAt.Equal(credentialExpiry) {
				t.Fatalf("unexpected result for an exact OpenBao response: %v", err)
			}
		})
	}
}

func TestOpenBaoDatabaseBindingObserverExpiresWithScheduledDeletion(t *testing.T) {
	deletion := time.Now().UTC().Add(2 * time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nativeOpenBaoSubkeys("1", deletion.Format(time.RFC3339Nano), false, `{"dsn":null,"ca":null}`)))
	}))
	defer server.Close()
	cfg, publication := openBaoBindingFixture(server)
	cfg.Issue = func(_ context.Context, read OpenBaoBindingRead) (OpenBaoBindingCredential, error) {
		return OpenBaoBindingCredential{Read: read, Token: fixtureMetadataToken, ExpiresAt: time.Now().Add(5 * time.Second)}, nil
	}
	observe, err := NewOpenBaoDatabaseBindingObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := observe(t.Context(), publication)
	if err != nil || !observation.ExpiresAt.Equal(deletion) {
		t.Fatalf("scheduled deletion did not bound the observation: %v", err)
	}
}

func TestOpenBaoDatabaseBindingObserverRejectsCrossScopeCredentialsAndRedirects(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/v1/infra/database/data/a-different-path", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	cfg, publication := openBaoBindingFixture(server)
	issuances := 0
	mutate := func(*OpenBaoBindingCredential) {}
	cfg.Issue = func(_ context.Context, read OpenBaoBindingRead) (OpenBaoBindingCredential, error) {
		issuances++
		credential := OpenBaoBindingCredential{Read: read, Token: fixtureMetadataToken, ExpiresAt: time.Now().Add(2 * time.Second)}
		mutate(&credential)
		return credential, nil
	}
	observe, err := NewOpenBaoDatabaseBindingObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Publication){
		func(p *Publication) { p.Key.Scope.Address.EnvironmentID = "ien-00000000000000002" },
		func(p *Publication) { p.Vault.Namespace = "other" },
		func(p *Publication) {
			p.Binding.Reference.Path = strings.Replace(p.Binding.Reference.Path, "/staging/", "/staging-foreign/", 1)
		},
		func(p *Publication) { p.Binding.Reference.Version = "2" },
		func(p *Publication) { p.Binding.SourceID = "db-other" },
	} {
		foreign := publication
		change(&foreign)
		if _, err := observe(t.Context(), foreign); !errors.Is(err, ErrUnavailable) || issuances != 0 || requests.Load() != 0 {
			t.Fatal("foreign metadata requested a credential or reached OpenBao")
		}
	}
	for _, change := range []func(*OpenBaoBindingCredential){
		func(c *OpenBaoBindingCredential) { c.Read.Version = "2" },
		func(c *OpenBaoBindingCredential) { c.ExpiresAt = time.Now().Add(-time.Second) },
		func(c *OpenBaoBindingCredential) { c.ExpiresAt = time.Now().Add(time.Minute) },
		func(c *OpenBaoBindingCredential) { c.Token = "" },
	} {
		mutate = change
		if _, err := observe(t.Context(), publication); !errors.Is(err, ErrUnavailable) || requests.Load() != 0 {
			t.Fatal("unscoped, expired or absent credential reached OpenBao")
		}
	}
	mutate = func(*OpenBaoBindingCredential) {}
	if _, err := observe(t.Context(), publication); !errors.Is(err, ErrUnavailable) || requests.Load() != 1 {
		t.Fatal("observer followed a redirection or did not reach the native route")
	}
}

func TestScopedOpenBaoDatabaseBindingObserverPinsTheExactNativeRead(t *testing.T) {
	var requests atomic.Int32
	var expected atomic.Pointer[OpenBaoBindingRead]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		read := expected.Load()
		if read == nil || r.Method != http.MethodGet || r.URL.Path != "/v1/"+read.Path || r.URL.RawQuery != "version=1" ||
			r.Header.Get("X-Vault-Namespace") != read.Vault.Namespace || r.Header.Get("X-Vault-Token") != fixtureMetadataToken {
			t.Error("scoped observer sent a request outside the exact physical version")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nativeOpenBaoSubkeys("1", "", false, `{"ca":null,"dsn":null}`)))
	}))
	t.Cleanup(server.Close)
	cfg, publication := openBaoBindingFixture(server)
	cfg.EnvironmentScoped = true
	pin := fixtureOpenBaoEnrollment()
	credentialPin := pin
	issuances := 0
	cfg.Issue = func(_ context.Context, read OpenBaoBindingRead) (OpenBaoBindingCredential, error) {
		issuances++
		if read != *expected.Load() {
			t.Fatal("issuer was asked for a different version or namespace")
		}
		return OpenBaoBindingCredential{Read: read, Token: fixtureMetadataToken, ExpiresAt: time.Now().Add(time.Second),
			Enrollment: credentialPin}, nil
	}
	if _, err := NewOpenBaoDatabaseBindingObserver(cfg); !errors.Is(err, ErrInvalid) {
		t.Fatal("scoped reader accepted the legacy namespace")
	}
	cfg.Vault.Namespace = cfg.Scope.openBaoNamespace()
	publication.Vault = cfg.Vault
	read := OpenBaoBindingRead{Scope: cfg.Scope, Vault: cfg.Vault,
		Path: cfg.Vault.KVMount + "/subkeys/account/staging/" + publication.Binding.SourceID, Version: "1"}
	expected.Store(&read)
	observe, err := NewOpenBaoDatabaseBindingObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observe(t.Context(), publication); !errors.Is(err, ErrUnavailable) || issuances != 0 {
		t.Fatal("missing WAL enrollment reached the credential issuer", err)
	}
	publication.Enrollment = pin
	foreign := pin
	foreign.MountAccessor = "kv_replacement"
	for _, invalid := range []databaseidentity.OpenBaoEnrollment{{}, foreign} {
		credentialPin = invalid
		if _, err := observe(t.Context(), publication); !errors.Is(err, ErrUnavailable) || requests.Load() != 0 {
			t.Fatal("unconfirmed OpenBao incarnation reached the native read", err)
		}
	}
	credentialPin = pin
	fact, err := observe(t.Context(), publication)
	if err != nil || fact.Enrollment != pin || requests.Load() != 1 {
		t.Fatalf("lost the witness for the exact native read: %+v, %v", fact, err)
	}
}

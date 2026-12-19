// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	databaseDataFixtureToken = "hvs.synthetic-one-use-database-fixture"
	databaseDataFixtureCA    = "synthetic-ca"
	databaseDataFixtureDSN   = "postgresql://synthetic-only@db.example.test/database"
	databaseDataFixtureBody  = `{"request_id":"889fabcb-3180-0ea8-6eb1-6d7f59551060","lease_id":"","renewable":false,"lease_duration":0,` +
		`"data":{"data":{"ca":"` + databaseDataFixtureCA + `","dsn":"` + databaseDataFixtureDSN + `"},"metadata":{"created_time":"2026-01-01T08:02:03.456789Z",` +
		`"custom_metadata":null,"deletion_time":"","destroyed":false,"version":1}},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}`
)

func databaseDataReaderFixture(t *testing.T, server *httptest.Server) (OpenBaoDatabaseDataReaderConfig, OpenBaoDatabaseDataRead) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return databaseDataReaderInputs(t, server.URL, roots)
}

func databaseDataReaderInputs(t *testing.T, origin string, roots *x509.CertPool) (OpenBaoDatabaseDataReaderConfig, OpenBaoDatabaseDataRead) {
	t.Helper()
	scope := workloaddelivery.Scope{InstallationID: "installation", ClusterID: "cluster", AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001", ComponentID: "web",
		NamespaceUID: "4eaf0bb1-8303-482a-b568-b2fe2ae30767", ServiceAccountUID: "7eaf0bb1-8303-482a-b568-b2fe2ae30767",
		VaultNamespace: "runtime", ProfileID: "profile", ProfileDigest: "sha256:" + strings.Repeat("a", 64),
		LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64), AssignmentGeneration: "2", Revision: "3"}
	vault := vaultkv.Endpoint{Origin: origin, KVMount: "fixture/database", Namespace: scope.VaultNamespace, AuthMode: vaultkv.AuthProtectedOAuth}
	cfg := OpenBaoDatabaseDataReaderConfig{InstallationID: scope.InstallationID, Vault: vault, RootCAs: roots, Timeout: time.Second,
		Issue: func(_ context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
			return databaseDataFixtureCredential(access), nil
		}}
	vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
	source := databaseidentity.SourceID(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID, "initial")
	selector := referencemeta.DatabaseWorkloadSelector{Slot: "DATABASE_DSN", SourceID: source, Version: "initial-1796947200000000", Key: "dsn"}
	binding := referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: vault,
		Reference:      workloaddelivery.Reference{Path: vault.KVMount + "/data/environment/" + source, Version: "1"},
		SourceRevision: "1", SourceDigest: "sha256:" + strings.Repeat("c", 64),
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: "7e49ca7c-28d3-453e-9a99-289e74388ef9", NamespaceID: "db-namespace", MountAccessor: "kv_fixture"}}
	read := OpenBaoDatabaseDataRead{Scope: scope, ServiceAccountID: "sva00000000000000000", ClientID: "soc00000000000000000", Selector: selector,
		Binding: binding, EvidenceExpiresAt: time.Now().Add(2 * time.Second)}
	refreshDatabaseDataFixtureDigest(t, &read)
	return cfg, read
}

func refreshDatabaseDataFixtureDigest(t *testing.T, read *OpenBaoDatabaseDataRead) {
	t.Helper()
	digest, err := read.Binding.BindingDigest()
	if err != nil {
		t.Fatal("invalid fixture binding", err)
	}
	read.BindingDigest = digest
}

func databaseDataFixtureCredential(access OpenBaoDatabaseDataAccess) OpenBaoDatabaseDataCredential {
	return OpenBaoDatabaseDataCredential{Access: access, Enrollment: access.Enrollment, EnrollmentExpiresAt: time.Now().Add(time.Second),
		Token: databaseDataFixtureToken, ExpiresAt: time.Now().Add(time.Second)}
}

func TestOpenBaoDatabaseDataReaderUsesExactChildVersion(t *testing.T) {
	var calls atomic.Int32
	var expected atomic.Pointer[OpenBaoDatabaseDataRead]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		read := expected.Load()
		if read == nil || r.Method != http.MethodGet || r.URL.EscapedPath() != "/v1/"+read.Binding.Reference.Path ||
			r.URL.RawQuery != "version=1" || r.TLS.Version != tls.VersionTLS13 || r.ProtoMajor != 1 ||
			r.Header.Get("X-Vault-Namespace") != read.Binding.Vault.Namespace || r.Header.Get("X-Vault-Token") != databaseDataFixtureToken ||
			r.Header.Get("X-Vault-No-Request-Forwarding") != "true" || r.Header.Get("Authorization") != "" || r.ContentLength != 0 {
			t.Error("reader did not use the exact TLS 1.3 child data route")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, databaseDataFixtureBody)
	}))
	defer server.Close()
	cfg, read := databaseDataReaderFixture(t, server)
	var attempt string
	var issues int
	cfg.Issue = func(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
		issues++
		want := expected.Load()
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(want.EvidenceExpiresAt) || !jwsv1.ValidJTI(access.AttemptID) || access.AttemptID == attempt ||
			access.Scope != want.Scope || access.ServiceAccountID != want.ServiceAccountID || access.ClientID != want.ClientID ||
			access.Selector != want.Selector || access.Vault != want.Binding.Vault || access.Path != want.Binding.Reference.Path ||
			access.Version != "1" || access.BindingDigest != want.BindingDigest || access.EvidenceExpiresAt != want.EvidenceExpiresAt ||
			access.Enrollment != want.Binding.Enrollment {
			t.Fatal("broker did not receive the exact approved request")
		}
		attempt = access.AttemptID
		return databaseDataFixtureCredential(access), nil
	}
	reader, err := NewOpenBaoDatabaseDataReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ key, value string }{{"dsn", databaseDataFixtureDSN}, {"ca", databaseDataFixtureCA}} {
		read := read
		read.Selector.Key = test.key
		read.Binding.Selector = read.Selector
		refreshDatabaseDataFixtureDigest(t, &read)
		expected.Store(&read)
		if got, err := reader.Read(t.Context(), read); err != nil || got != test.value {
			t.Fatal("reader failed to return exactly the selected field", err)
		}
	}
	if calls.Load() != 2 || issues != 2 {
		t.Fatal("each authorized selector must consume only one data request")
	}
}

func TestOpenBaoDatabaseDataReaderRejectsUnauthorizedCoordinates(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer foreign.Close()
	cfg, read := databaseDataReaderFixture(t, server)
	cfg.Issue = func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
		t.Error("unauthorized binding reached the issuer")
		return OpenBaoDatabaseDataCredential{}, nil
	}
	reader, err := NewOpenBaoDatabaseDataReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		change   func(*OpenBaoDatabaseDataRead)
		redigest bool
	}{
		{"expired evidence", func(r *OpenBaoDatabaseDataRead) { r.EvidenceExpiresAt = time.Now().Add(-time.Second) }, false},
		{"foreign installation", func(r *OpenBaoDatabaseDataRead) { r.Scope.InstallationID = "other-installation" }, false},
		{"unsealed scope", func(r *OpenBaoDatabaseDataRead) { r.Scope.LaunchPlanDigest = "" }, false},
		{"wrong logical root", func(r *OpenBaoDatabaseDataRead) { r.Scope.VaultNamespace = "different-root" }, false},
		{"wrong federated account type", func(r *OpenBaoDatabaseDataRead) { r.ServiceAccountID = r.ClientID }, false},
		{"wrong federated client type", func(r *OpenBaoDatabaseDataRead) { r.ClientID = r.ServiceAccountID }, false},
		{"foreign origin with consistent digest", func(r *OpenBaoDatabaseDataRead) { r.Binding.Vault.Origin = foreign.URL }, true},
		{"foreign child with consistent digest", func(r *OpenBaoDatabaseDataRead) {
			scope := r.Scope
			r.Binding.Vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID,
				scope.ApplicationID, "ien-00000000000000002")
		}, true},
		{"foreign KV mount with consistent digest", func(r *OpenBaoDatabaseDataRead) {
			r.Binding.Reference.Path = "other/" + r.Binding.Reference.Path
			r.Binding.Vault.KVMount = "other/" + r.Binding.Vault.KVMount
		}, true},
		{"wrong physical source with consistent digest", func(r *OpenBaoDatabaseDataRead) { r.Binding.Reference.Path += "-other" }, true},
		{"wrong version with consistent digest", func(r *OpenBaoDatabaseDataRead) { r.Binding.Reference.Version = "2" }, true},
		{"another selector", func(r *OpenBaoDatabaseDataRead) { r.Selector.Slot = "OTHER_SLOT" }, false},
		{"unsupported key with consistent digest", func(r *OpenBaoDatabaseDataRead) { r.Selector.Key = "password"; r.Binding.Selector = r.Selector }, true},
		{"foreign enrollment", func(r *OpenBaoDatabaseDataRead) {
			r.Binding.Enrollment.Generation = "9e49ca7c-28d3-453e-9a99-289e74388ef9"
		}, false},
		{"stale digest", func(r *OpenBaoDatabaseDataRead) { r.Binding.SourceRevision = "2" }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := read
			test.change(&changed)
			if test.redigest {
				refreshDatabaseDataFixtureDigest(t, &changed)
			}
			if got, err := reader.Read(t.Context(), changed); got != "" || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatal("unapproved binding produced a value or unredacted error", err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("unapproved binding reached an HTTPS endpoint")
	}
}

func TestOpenBaoDatabaseDataReaderRejectsUnboundBrokerToken(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	base, read := databaseDataReaderFixture(t, server)
	for _, test := range []struct {
		name   string
		change func(*OpenBaoDatabaseDataCredential)
	}{
		{"other attempt", func(c *OpenBaoDatabaseDataCredential) { c.Access.AttemptID = "different" }},
		{"other path", func(c *OpenBaoDatabaseDataCredential) { c.Access.Path += "-other" }},
		{"other key", func(c *OpenBaoDatabaseDataCredential) { c.Access.Selector.Key = "ca" }},
		{"generation moved", func(c *OpenBaoDatabaseDataCredential) {
			c.Enrollment.Generation = "9e49ca7c-28d3-453e-9a99-289e74388ef9"
		}},
		{"namespace recreated", func(c *OpenBaoDatabaseDataCredential) { c.Enrollment.NamespaceID = "new-namespace" }},
		{"mount recreated", func(c *OpenBaoDatabaseDataCredential) { c.Enrollment.MountAccessor = "kv_recreated" }},
		{"stale enrollment confirmation", func(c *OpenBaoDatabaseDataCredential) { c.EnrollmentExpiresAt = time.Now().Add(-time.Second) }},
		{"expired token", func(c *OpenBaoDatabaseDataCredential) { c.ExpiresAt = time.Now().Add(-time.Second) }},
		{"excess token lifetime", func(c *OpenBaoDatabaseDataCredential) { c.ExpiresAt = time.Now().Add(time.Minute) }},
		{"malformed token", func(c *OpenBaoDatabaseDataCredential) { c.Token += "\n" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			cfg.Issue = func(_ context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
				credential := databaseDataFixtureCredential(access)
				test.change(&credential)
				return credential, nil
			}
			reader, err := NewOpenBaoDatabaseDataReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := reader.Read(t.Context(), read); got != "" || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatal("unverified credential produced a value or unredacted error", err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("reader dispatched an unverified token")
	}
}

func TestOpenBaoDatabaseDataReaderDoesNotRedirectOrTrustLegacyTLS(t *testing.T) {
	var redirected atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer foreign.Close()
	for _, name := range []string{"redirect", "legacy TLS"} {
		t.Run(name, func(t *testing.T) {
			var received atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				http.Redirect(w, r, foreign.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			}))
			if name == "legacy TLS" {
				server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
			}
			server.StartTLS()
			defer server.Close()
			cfg, read := databaseDataReaderFixture(t, server)
			reader, err := NewOpenBaoDatabaseDataReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := reader.Read(t.Context(), read); got != "" || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatal("reader accepted invalid transport", err)
			}
			if name == "redirect" && received.Load() != 1 || name == "legacy TLS" && received.Load() != 0 {
				t.Fatal("reader reached an unexpected endpoint")
			}
		})
	}
	if redirected.Load() != 0 {
		t.Fatal("reader followed an untrusted redirect")
	}
}

func TestOpenBaoDatabaseDataReaderRejectsUnverifiedVersionResponse(t *testing.T) {
	for _, test := range []struct {
		name, from, to string
		status         int
	}{
		{name: "latest version", from: `"version":1`, to: `"version":2`},
		{name: "noncanonical version", from: `"version":1`, to: `"version":1.0`},
		{name: "duplicate version", from: `"version":1`, to: `"version":2,"version":1`},
		{name: "deleted", from: `"deletion_time":""`, to: `"deletion_time":"2026-05-19T08:02:03Z"`},
		{name: "scheduled deletion", from: `"deletion_time":""`, to: `"deletion_time":"2099-05-19T08:02:03Z"`},
		{name: "destroyed", from: `"destroyed":false`, to: `"destroyed":true`},
		{name: "missing sibling", from: `"ca":"` + databaseDataFixtureCA + `",`, to: ``},
		{name: "non-string sibling", from: `"ca":"` + databaseDataFixtureCA + `"`, to: `"ca":null`},
		{name: "extra credential", from: `"ca":"` + databaseDataFixtureCA + `",`, to: `"extra":"other","ca":"fixture",`},
		{name: "invalid JSON unicode", from: databaseDataFixtureCA, to: `\ud800`},
		{name: "unknown envelope", from: `"warnings":null`, to: `"extra":true`},
		{name: "token in reply", from: `"auth":null`, to: `"auth":{"client_token":"synthetic"}`},
		{name: "oversized result", from: databaseDataFixtureCA, to: strings.Repeat("a", maxOpenBaoDatabaseDataBody)},
		{name: "native missing version", status: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				_, _ = io.WriteString(w, strings.Replace(databaseDataFixtureBody, test.from, test.to, 1))
			}))
			defer server.Close()
			cfg, read := databaseDataReaderFixture(t, server)
			reader, err := NewOpenBaoDatabaseDataReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := reader.Read(t.Context(), read); got != "" || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatal("reader released unverified database material", err)
			}
		})
	}
}

func TestOpenBaoDatabaseDataReaderHonorsOwnerDeadlineDuringIssuance(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	cfg, read := databaseDataReaderFixture(t, server)
	cfg.Issue = func(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("the owner evidence deadline did not bound the broker call")
		}
		return databaseDataFixtureCredential(access), nil
	}
	reader, err := NewOpenBaoDatabaseDataReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	read.EvidenceExpiresAt = time.Now().Add(50 * time.Millisecond)
	if got, err := reader.Read(t.Context(), read); got != "" || !errors.Is(err, vaultkv.ErrUnavailable) || calls.Load() != 0 {
		t.Fatal("newly issued token outlived the owner decision and reached OpenBao", err)
	}
}

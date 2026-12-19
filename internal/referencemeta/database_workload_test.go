// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	databaseRuntimePeer   = "spiffe://owners.example/d6/database"
	databaseRuntimeCaller = "spiffe://iori.example/workload-projection"
)

func TestDatabaseWorkloadClientBindsExactLogicalBatch(t *testing.T) {
	query := databaseWorkloadTestQuery()
	cfg := databaseWorkloadTestConfig()
	requests := make(chan databaseWorkloadRequest, 2)
	tlsFixture := newTLSFixture(t)
	cfg.Owner = tlsFixture.serve(t, databaseRuntimePeer, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != DatabaseWorkloadPath || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], databaseRuntimeCaller) ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("database owner received the wrong channel, path, or credentials")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(r.Body)
		var request databaseWorkloadRequest
		if err != nil || !jwsv1.DecodeCanonical(body, &request) || !jwsv1.ValidJTI(request.RequestID) ||
			request.Version != databaseWorkloadVersion || !reflect.DeepEqual(request.Query, query) {
			t.Error("database owner received the wrong logical scope or selectors")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- request
		reply := databaseWorkloadTestResponse(request, databaseWorkloadDigest(body), time.Now().UTC())
		reply.Items[0], reply.Items[1] = reply.Items[1], reply.Items[0]
		raw, err := encodeDatabaseWorkload(reply)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	cfg.Owner.PeerURI = databaseRuntimePeer
	cfg.Owner.ClientCertificate = tlsFixture.leaf(t, x509.ExtKeyUsageClientAuth, databaseRuntimeCaller)
	client, err := NewDatabaseWorkloadClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := client.ReadWorkloadBindings(t.Context(), query)
		if err != nil || len(got) != len(query.Selectors) {
			t.Fatalf("read returned %d items, error %v", len(got), err)
		}
		if got[0].Selector != query.Selectors[0] || got[1].Selector != query.Selectors[1] ||
			got[0].Vault.KVMount != "database" || got[1].Vault.KVMount != "providers/postgres" ||
			got[0].Reference.Version != "9223372036854775807" || got[1].Reference.Version != "17" ||
			got[0].SourceRevision != "7" || got[0].SourceDigest != databaseWorkloadDigest([]byte("owner mapping")) {
			t.Fatal("owner results were reordered, truncated, or lost their durable witness")
		}
	}
	if first, second := <-requests, <-requests; first.RequestID == second.RequestID {
		t.Fatal("fresh requests reused their challenge")
	}
}

func TestDatabaseWorkloadClientRejectsForeignOwnerAndScope(t *testing.T) {
	cfg := databaseWorkloadTestConfig()
	var calls atomic.Int32
	cfg.Owner = newTLSFixture(t).serve(t, "spiffe://owners.example/other/database", func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	})
	cfg.Owner.PeerURI = databaseRuntimePeer
	client, err := NewDatabaseWorkloadClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	query := databaseWorkloadTestQuery()
	if got, err := client.ReadWorkloadBindings(t.Context(), query); got != nil || !errors.Is(err, access.ErrUnavailable) || calls.Load() != 0 {
		t.Fatalf("foreign owner returned %d items, error %v, requests %d", len(got), err, calls.Load())
	}
	for _, edit := range []func(*DatabaseWorkloadQuery){
		func(q *DatabaseWorkloadQuery) { q.Scope.InstallationID = "foreign" },
		func(q *DatabaseWorkloadQuery) { q.Scope.VaultNamespace = "foreign" },
		func(q *DatabaseWorkloadQuery) { q.ServiceAccountID = "service_account:workload-sa" },
		func(q *DatabaseWorkloadQuery) { q.Selectors[1].Slot = q.Selectors[0].Slot },
		func(q *DatabaseWorkloadQuery) { q.Selectors[1].SourceID = "db/*" },
		func(q *DatabaseWorkloadQuery) { q.Selectors[1].Key = "_iori_operation_reserved" },
	} {
		query := databaseWorkloadTestQuery()
		edit(&query)
		if client.acceptsWorkloadBindings(query) {
			t.Fatal("foreign or noncanonical query accepted")
		}
	}
	for _, mounts := range [][]string{nil, {"database", "database"}, {"database", "database/submount"}, {"database/data/other"},
		{"iori"}, {"auth/extern"}, {"sys"}, {"identity"}, {"cubbyhole"}, {"db/*"}} {
		cfg.Mounts = mounts
		if _, err := NewDatabaseWorkloadClient(cfg); !errors.Is(err, errInvalidConfig) {
			t.Fatalf("mounts %q passed with %v", mounts, err)
		}
	}
	cfg.Mounts = databaseWorkloadTestConfig().Mounts
	cfg.Owner.Path = DatabasePath
	if _, err := NewDatabaseWorkloadClient(cfg); !errors.Is(err, errInvalidConfig) {
		t.Fatalf("declaration actor endpoint passed runtime configuration with %v", err)
	}
}

func TestDatabaseWorkloadClientRequiresCompleteFreshAuthoritativeReply(t *testing.T) {
	cfg := databaseWorkloadTestConfig()
	client := &DatabaseWorkloadClient{vault: cfg.Vault, mounts: cfg.Mounts}
	request := databaseWorkloadRequest{Version: databaseWorkloadVersion, RequestID: "5109bf52-d02b-4af5-be60-bf6cefe901b1", Query: databaseWorkloadTestQuery()}
	body, err := encodeDatabaseWorkload(request)
	if err != nil {
		t.Fatal(err)
	}
	digest := databaseWorkloadDigest(body)
	deny := func(reply *databaseWorkloadResponse) {
		reply.Items[0].Result, reply.Items[0].Binding = missingOrMismatch, nil
	}
	for _, tc := range []struct {
		name    string
		edit    func(*databaseWorkloadResponse)
		editRaw func([]byte) []byte
		wantErr error
	}{
		{name: "complete authoritative denial", edit: deny},
		{name: "denial cannot hide an unknown outcome", edit: func(r *databaseWorkloadResponse) {
			deny(r)
			r.Items[1].Result, r.Items[1].Binding = unavailable, nil
		}, wantErr: access.ErrUnavailable},
		{name: "denial carries physical metadata", edit: func(r *databaseWorkloadResponse) { r.Items[0].Result = missingOrMismatch }, wantErr: access.ErrUnavailable},
		{name: "wrong challenge", edit: func(r *databaseWorkloadResponse) { r.RequestID = "5109bf52-d02b-4af5-be60-bf6cefe901b2" }, wantErr: access.ErrUnavailable},
		{name: "wrong request digest", edit: func(r *databaseWorkloadResponse) { r.RequestDigest = r.Items[0].Binding.SourceDigest }, wantErr: access.ErrUnavailable},
		{name: "omitted selector", edit: func(r *databaseWorkloadResponse) { r.Items = r.Items[:1] }, wantErr: access.ErrUnavailable},
		{name: "duplicate selector", edit: func(r *databaseWorkloadResponse) { r.Items[1].Selector = r.Items[0].Selector }, wantErr: access.ErrUnavailable},
		{name: "foreign logical version", edit: func(r *databaseWorkloadResponse) { r.Items[1].Selector.Version = "rotation~3" }, wantErr: access.ErrUnavailable},
		{name: "foreign origin", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.Origin = "https://other.test" }, wantErr: access.ErrUnavailable},
		{name: "foreign namespace", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.Namespace = "another" }, wantErr: access.ErrUnavailable},
		{name: "primary Iori KV mount", edit: func(r *databaseWorkloadResponse) {
			r.Items[0].Binding.Vault.KVMount, r.Items[0].Binding.Reference.Path = "iori", "iori/data/database"
		}, wantErr: access.ErrUnavailable},
		{name: "mismatched mount and path", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Path = "providers/postgres/data/app" }, wantErr: access.ErrUnavailable},
		{name: "metadata route", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Path = "database/metadata/app" }, wantErr: access.ErrUnavailable},
		{name: "wildcard path", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Path = "database/data/*" }, wantErr: access.ErrUnavailable},
		{name: "unpinned version", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Version = "0" }, wantErr: access.ErrUnavailable},
		{name: "overflowing physical version", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Version = "9223372036854775808" }, wantErr: access.ErrUnavailable},
		{name: "noncanonical source revision", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.SourceRevision = "07" }, wantErr: access.ErrUnavailable},
		{name: "missing source digest", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.SourceDigest = "" }, wantErr: access.ErrUnavailable},
		{name: "expired proof", edit: func(r *databaseWorkloadResponse) {
			r.MeasuredAt = r.MeasuredAt.Add(-3 * time.Second)
			r.ReadAt = r.ReadAt.Add(-3 * time.Second)
			r.ExpiresAt = r.ExpiresAt.Add(-3 * time.Second)
		}, wantErr: access.ErrUnavailable},
		{name: "TTL too long", edit: func(r *databaseWorkloadResponse) { r.ExpiresAt = r.MeasuredAt.Add(databaseWorkloadTTL + time.Second) }, wantErr: access.ErrUnavailable},
		{name: "read before measurement", edit: func(r *databaseWorkloadResponse) { r.ReadAt = r.MeasuredAt.Add(-time.Second) }, wantErr: access.ErrUnavailable},
		{name: "future measurement", edit: func(r *databaseWorkloadResponse) {
			r.MeasuredAt = r.MeasuredAt.Add(time.Minute)
			r.ReadAt = r.ReadAt.Add(time.Minute)
			r.ExpiresAt = r.ExpiresAt.Add(time.Minute)
		}, wantErr: access.ErrUnavailable},
		{name: "unknown value field", editRaw: func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"sourceRevision":"7"`), []byte(`"sourceRevision":"7","value":"unexpected"`), 1)
		}, wantErr: access.ErrUnavailable},
		{name: "noncanonical JSON", editRaw: func(raw []byte) []byte { return append(raw, '\n') }, wantErr: access.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			reply := databaseWorkloadTestResponse(request, digest, now)
			if tc.edit != nil {
				tc.edit(&reply)
			}
			raw, err := encodeDatabaseWorkload(reply)
			if err != nil {
				t.Fatal(err)
			}
			if tc.editRaw != nil {
				raw = tc.editRaw(raw)
			}
			got, expiresAt, err := client.decodeWorkloadBindings(raw, request, digest, now)
			if got != nil || !errors.Is(err, tc.wantErr) ||
				(tc.wantErr == nil && !expiresAt.Equal(reply.ExpiresAt)) || (tc.wantErr != nil && !expiresAt.IsZero()) {
				t.Fatalf("read returned %d items, expiry %v and error %v, want error %v", len(got), expiresAt, err, tc.wantErr)
			}
		})
	}
}

func TestDatabaseWorkloadEnvironmentBindingPinsNamespaceAndEnrollment(t *testing.T) {
	config, query, observation := databaseScopedWorkloadTestObservation()
	client := &DatabaseWorkloadClient{installation: config.InstallationID, vault: config.Vault, mounts: config.Mounts, environmentScoped: true}
	request := databaseWorkloadRequest{Version: databaseWorkloadVersion, RequestID: "5109bf52-d02b-4af5-be60-bf6cefe901b1", Query: query}
	body, err := encodeDatabaseWorkload(request)
	if err != nil {
		t.Fatal(err)
	}
	digest := databaseWorkloadDigest(body)
	if !client.acceptsWorkloadBindings(query) {
		t.Fatal("client refused the installed primary namespace")
	}
	untrustedQuery := query
	untrustedQuery.Scope.VaultNamespace = observation.Bindings[0].Vault.Namespace
	if client.acceptsWorkloadBindings(untrustedQuery) {
		t.Fatal("client accepted a namespace chosen in the workload query")
	}

	for _, tc := range []struct {
		name string
		edit func(*databaseWorkloadResponse)
	}{
		{name: "complete response"},
		{name: "namespace chosen by owner", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.Namespace = "outside" }},
		{name: "primary namespace", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.Namespace = config.Vault.Namespace }},
		{name: "missing enrollment", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Enrollment = nil }},
		{name: "bad generation", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Enrollment.Generation = "old" }},
		{name: "root provider identity", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Enrollment.NamespaceID = "root" }},
		{name: "missing accessor", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Enrollment.MountAccessor = "" }},
		{name: "wrong origin", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.Origin = "https://other.test" }},
		{name: "wrong auth", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Vault.AuthMode = vaultkv.AuthKanameJWT }},
		{name: "non-exact mount", edit: func(r *databaseWorkloadResponse) {
			r.Items[0].Binding.Vault.KVMount = "database/other"
			r.Items[0].Binding.Reference.Path = "database/other/data/app"
		}},
		{name: "wrong declared version", edit: func(r *databaseWorkloadResponse) { r.Items[0].Selector.Version = "rotation~3" }},
		{name: "invalid physical version", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.Reference.Version = "01" }},
		{name: "missing source digest", edit: func(r *databaseWorkloadResponse) { r.Items[0].Binding.SourceDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now().UTC()
			reply := databaseWorkloadTestResponse(request, digest, start)
			for i, binding := range observation.Bindings {
				reply.Items[i].Binding.Vault = databaseWorkloadVault(binding.Vault)
				reply.Items[i].Binding.Enrollment = &binding.Enrollment
			}
			if tc.edit != nil {
				tc.edit(&reply)
			}
			raw, err := encodeDatabaseWorkload(reply)
			if err != nil {
				t.Fatal(err)
			}
			got, expiresAt, err := client.decodeWorkloadBindings(raw, request, digest, start)
			if tc.edit != nil {
				if got != nil || !expiresAt.IsZero() || !errors.Is(err, access.ErrUnavailable) {
					t.Fatalf("invalid observation returned bindings %v, expiry %v and error %v", got, expiresAt, err)
				}
				return
			}
			if !reflect.DeepEqual(got, observation.Bindings) || !expiresAt.Equal(reply.ExpiresAt) || err != nil {
				t.Fatalf("lost owner's binding or deadline, got %v, %v, %v", got, expiresAt, err)
			}
			legacyClient := &DatabaseWorkloadClient{vault: config.Vault, mounts: config.Mounts}
			legacyClient.vault.Namespace = observation.Bindings[0].Vault.Namespace
			if got, expiry, err := legacyClient.decodeWorkloadBindings(raw, request, digest, start); got != nil || !expiry.IsZero() || !errors.Is(err, access.ErrUnavailable) {
				t.Fatalf("legacy client accepted scoped binding, got %v, %v, %v", got, expiry, err)
			}
		})
	}
}

func TestDatabaseWorkloadBindingValidationSeparatesScopedAndLegacy(t *testing.T) {
	config, query, observation := databaseScopedWorkloadTestObservation()
	binding := observation.Bindings[0]
	if !binding.ValidForScope(config.Vault, config.Mounts, query.Scope) {
		t.Fatal("valid scoped source witness was rejected")
	}
	if binding.ValidFor(binding.Vault, config.Mounts) {
		t.Fatal("legacy validator accepted a scoped source witness")
	}
	foreign := query.Scope
	foreign.EnvironmentID = "ien-1123456789abcdefg"
	if binding.ValidForScope(config.Vault, config.Mounts, foreign) {
		t.Fatal("scoped validator accepted a cross-Environment source witness")
	}
	foreign = query.Scope
	foreign.VaultNamespace = binding.Vault.Namespace
	if binding.ValidForScope(config.Vault, config.Mounts, foreign) {
		t.Fatal("scoped validator accepted workload namespace from binding")
	}
	binding.Vault.Namespace = config.Vault.Namespace
	binding.Enrollment = databaseidentity.OpenBaoEnrollment{}
	if !binding.ValidFor(config.Vault, config.Mounts) || binding.ValidForScope(config.Vault, config.Mounts, query.Scope) {
		t.Fatal("legacy source witness did not remain distinct from scoped source witness")
	}
}

func databaseScopedWorkloadTestObservation() (DatabaseWorkloadConfig, DatabaseWorkloadQuery, DatabaseWorkloadObservation) {
	config, query := databaseWorkloadTestConfig(), databaseWorkloadTestQuery()
	config.Vault.Namespace, query.Scope.VaultNamespace = "", ""
	config.EnvironmentScoped = true
	scope := query.Scope
	namespace := databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.AccountID, scope.ProjectID, scope.ApplicationID, scope.EnvironmentID)
	observation := databaseOwnerTestRuntime(query)
	for i := range observation.Bindings {
		binding := &observation.Bindings[i]
		binding.Vault.Namespace = namespace
		binding.Enrollment = databaseidentity.OpenBaoEnrollment{
			Generation: "5109bf52-d02b-4af5-be60-bf6cefe90160", NamespaceID: "fake-namespace-id",
			MountAccessor: []string{"kv_testprimary", "kv_testaudit"}[i],
		}
	}
	return config, query, observation
}

func databaseWorkloadTestConfig() DatabaseWorkloadConfig {
	return DatabaseWorkloadConfig{InstallationID: testInstallation, Vault: vaultkv.Endpoint{
		Origin: "https://vault.test", Namespace: "tenant", KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth,
	}, Mounts: []string{"database", "providers/postgres"}}
}

func databaseWorkloadTestQuery() DatabaseWorkloadQuery {
	scope := workloaddelivery.Scope{InstallationID: testInstallation, ClusterID: "cluster-a", AccountID: testAddress.AccountID,
		ProjectID: testAddress.ProjectID, ApplicationID: testAddress.ApplicationID, EnvironmentID: testAddress.EnvironmentID,
		ComponentID: "worker", ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901a1", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901a2",
		VaultNamespace: "tenant", AssignmentGeneration: "7", Revision: "11"}
	return DatabaseWorkloadQuery{Scope: scope, ServiceAccountID: "workload-sa", ClientID: "workload-client",
		Selectors: []DatabaseWorkloadSelector{{Slot: "DATABASE_URL", SourceID: "primary-db", Version: "rotation~2", Key: "url"},
			{Slot: "AUDIT_URL", SourceID: "audit-db", Version: "stable-v3", Key: "url"}}}
}

func databaseWorkloadTestResponse(request databaseWorkloadRequest, digest string, now time.Time) databaseWorkloadResponse {
	cfg := databaseWorkloadTestConfig()
	reply := databaseWorkloadResponse{Version: request.Version, RequestID: request.RequestID, RequestDigest: digest,
		MeasuredAt: now, ReadAt: now, ExpiresAt: now.Add(2 * time.Second), Items: make([]databaseWorkloadItem, len(request.Query.Selectors))}
	for i, selector := range request.Query.Selectors {
		vault := cfg.Vault
		vault.KVMount = cfg.Mounts[i]
		reply.Items[i] = databaseWorkloadItem{Selector: selector, Result: confirmed, Binding: &databaseWorkloadBinding{
			Vault: databaseWorkloadVault(vault), Reference: workloaddelivery.Reference{
				Path: vault.KVMount + "/data/app/credentials", Version: []string{"9223372036854775807", "17"}[i]},
			SourceRevision: "7", SourceDigest: databaseWorkloadDigest([]byte("owner mapping")),
		}}
	}
	return reply
}

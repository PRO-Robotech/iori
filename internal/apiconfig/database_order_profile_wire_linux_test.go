//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestDatabaseProviderDirectoryMutualTLS(t *testing.T) {
	selection := directoryWireSelection()
	installation := selection.Scope.InstallationID
	preAssignment := selection.Scope
	preAssignment.Address.ApplicationID = "iap-00000000000000002"
	var probes, reads atomic.Int32
	endpoint, transport, foreignMetadata, foreignWriter := directoryWireTLS(t, func(config NativeDatabaseProviderRuntime) http.Handler {
		handler, err := databaseProviderDirectoryHandler(installation, config,
			func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
				probes.Add(1)
				if scope != preAssignment || class != spec.DatabaseClassPostgresSmall {
					t.Errorf("preflight received a different scope or class: %v, %s", scope, class)
				}
				return time.Now().Add(time.Second), ctx.Err()
			},
			func(ctx context.Context, got DatabaseProviderSelection) (databaseProviderProfile, error) {
				reads.Add(1)
				deadline, ok := ctx.Deadline()
				if got != selection || !ok || time.Until(deadline) > dborderowner.DatabaseProviderProbeLifetime {
					t.Errorf("profile read received a different selection or an invalid deadline: %+v, %v", got, deadline)
				}
				return directoryWireProfile(time.Now().Add(time.Minute)), ctx.Err()
			})
		if err != nil {
			t.Fatal(err)
		}
		return handler
	})

	probe, err := NewDatabaseProviderProbeClient(preAssignment, transport)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := probe(t.Context(), preAssignment, spec.DatabaseClassPostgresSmall); err != nil || !time.Now().Before(until) {
		t.Fatalf("preflight for an unassigned scope failed: %v, %v", until, err)
	}
	read, err := newDatabaseProviderProfileClient(installation, transport)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(dborderowner.DatabaseProviderProbeLifetime)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	profile, err := read(ctx, selection)
	expected := directoryWireProfile(profile.ValidUntil)
	if err != nil || profile != expected || !profile.validAt(time.Now()) || profile.ValidUntil.After(deadline) {
		t.Fatalf("expected current exact provider profile within the operation lifetime: %+v, %v", profile, err)
	}

	wrongMetadata := transport
	wrongMetadata.ClientCertificate = foreignMetadata
	wrongWriter := transport
	wrongWriter.RootCAs = foreignWriter
	wrongURI := transport
	wrongURI.PeerURI = "spiffe://provider.example/different-owner"
	for _, untrusted := range []ownerhttp.Config{wrongMetadata, wrongWriter, wrongURI} {
		client, err := newDatabaseProviderProfileClient(installation, untrusted)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client(t.Context(), selection); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("different peer identity was accepted: %v", err)
		}
	}

	rawHTTP := &http.Client{Timeout: dborderowner.DatabaseProviderProbeLifetime, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: transport.RootCAs,
			Certificates: []tls.Certificate{transport.ClientCertificate}},
	}}
	t.Cleanup(rawHTTP.CloseIdleConnections)
	body := directoryWireJSON(t, databaseProviderProfileRequest{Version: 1,
		RequestID: "00000000-0000-4000-8000-000000000004", Selection: selection})
	crossInstallation := strings.Replace(string(body), installation, "foreign", 1)
	wrongNamespace := strings.Replace(string(body), selection.Vault.Namespace, "iori-databases/foreign", 1)
	foreignProbe := directoryWireJSON(t, databaseProviderProbeRequest{Version: 1,
		RequestID: "00000000-0000-4000-8000-000000000004",
		Scope:     dborderowner.Scope{InstallationID: "foreign", Address: selection.Scope.Address}, Class: spec.DatabaseClassPostgresSmall})
	for _, tc := range []struct {
		name, method, path, content string
		bearer                      string
		want                        int
	}{
		{"query", http.MethodPost, databaseProviderProfilePath + "?extra=1", string(body), "", http.StatusNotFound},
		{"method", http.MethodGet, databaseProviderProfilePath, string(body), "", http.StatusMethodNotAllowed},
		{"bearer", http.MethodPost, databaseProviderProfilePath, string(body), "Bearer rejected", http.StatusForbidden},
		{"added field", http.MethodPost, databaseProviderProfilePath, `{"extra":true,` + string(body[1:]), "", http.StatusBadRequest},
		{"duplicate field", http.MethodPost, databaseProviderProfilePath, `{"version":1,` + string(body[1:]), "", http.StatusBadRequest},
		{"oversized", http.MethodPost, databaseProviderProfilePath, strings.Repeat(" ", databaseProviderProbeLimit+1), "", http.StatusBadRequest},
		{"foreign profile scope", http.MethodPost, databaseProviderProfilePath, crossInstallation, "", http.StatusForbidden},
		{"foreign Vault scope", http.MethodPost, databaseProviderProfilePath, wrongNamespace, "", http.StatusBadRequest},
		{"foreign preflight scope", http.MethodPost, databaseProviderProbePath, string(foreignProbe), "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := http.NewRequestWithContext(t.Context(), tc.method, endpoint+tc.path, strings.NewReader(tc.content))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			if tc.bearer != "" {
				request.Header.Set("Authorization", tc.bearer)
			}
			response, err := rawHTTP.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("received unexpected status %d and cache control %q", response.StatusCode, response.Header.Get("Cache-Control"))
			}
		})
	}
	if probes.Load() != 1 || reads.Load() != 1 {
		t.Fatalf("rejected requests reached the provider: %d probes, %d profile reads", probes.Load(), reads.Load())
	}
}

func TestDatabaseProviderProfileClientValidatesReplyPins(t *testing.T) {
	selection := directoryWireSelection()
	cases := []struct {
		name   string
		alter  func(*databaseProviderProfileResponse)
		result error
	}{
		{"correlated absence", func(r *databaseProviderProfileResponse) { r.Profile = nil }, dborderowner.ErrNotFound},
		{"other request", func(r *databaseProviderProfileResponse) { r.Request.RequestID = "00000000-0000-4000-8000-000000000004" }, dborderowner.ErrUnavailable},
		{"other scope", func(r *databaseProviderProfileResponse) { r.Request.Selection.Scope.Address.AccountID = "other" }, dborderowner.ErrUnavailable},
		{"other target", func(r *databaseProviderProfileResponse) { r.Request.Selection.TargetID = "other" }, dborderowner.ErrUnavailable},
		{"other cluster", func(r *databaseProviderProfileResponse) { r.Request.Selection.ClusterID = "other" }, dborderowner.ErrUnavailable},
		{"other component", func(r *databaseProviderProfileResponse) { r.Request.Selection.ComponentID = "other" }, dborderowner.ErrUnavailable},
		{"other service account", func(r *databaseProviderProfileResponse) {
			r.Request.Selection.ServiceAccountID = "sva00000000000000002"
		}, dborderowner.ErrUnavailable},
		{"other client", func(r *databaseProviderProfileResponse) { r.Request.Selection.ClientID = "soc00000000000000002" }, dborderowner.ErrUnavailable},
		{"other assignment", func(r *databaseProviderProfileResponse) { r.Request.Selection.AssignmentGeneration++ }, dborderowner.ErrUnavailable},
		{"other revision", func(r *databaseProviderProfileResponse) { r.Request.Selection.SpecRevision++ }, dborderowner.ErrUnavailable},
		{"other digest", func(r *databaseProviderProfileResponse) {
			r.Request.Selection.SpecDigest = "sha256:" + strings.Repeat("b", 64)
		}, dborderowner.ErrUnavailable},
		{"other Vault", func(r *databaseProviderProfileResponse) { r.Request.Selection.Vault.KVMount = "other" }, dborderowner.ErrUnavailable},
		{"invalid namespace UID", func(r *databaseProviderProfileResponse) { r.Profile.ProviderNamespaceUID = "" }, dborderowner.ErrUnavailable},
		{"invalid enrollment", func(r *databaseProviderProfileResponse) { r.Profile.Enrollment.NamespaceID = "root" }, dborderowner.ErrUnavailable},
		{"expired", func(r *databaseProviderProfileResponse) { r.Profile.ValidUntil = time.Now().Add(-time.Second) }, dborderowner.ErrUnavailable},
		{"too long", func(r *databaseProviderProfileResponse) { r.Profile.ValidUntil = time.Now().Add(time.Minute) }, dborderowner.ErrUnavailable},
	}
	var nextCase atomic.Int32
	_, cfg, _, _ := directoryWireTLS(t, func(NativeDatabaseProviderRuntime) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request databaseProviderProfileRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("could not decode profile lookup: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			profile := directoryWireProfile(time.Now().Add(time.Second))
			reply := databaseProviderProfileResponse{Request: request, Profile: &profile}
			cases[nextCase.Load()].alter(&reply)
			body, err := json.Marshal(reply)
			if err != nil {
				t.Errorf("could not encode profile reply: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		})
	})
	read, err := newDatabaseProviderProfileClient(selection.Scope.InstallationID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextCase.Store(int32(i))
			if got, err := read(t.Context(), selection); got != (databaseProviderProfile{}) || !errors.Is(err, tc.result) {
				t.Fatalf("received %+v, %v, expected %v", got, err, tc.result)
			}
		})
	}
}

func directoryWireSelection() DatabaseProviderSelection {
	scope := metadataDispatchScope("account")
	a := scope.Address
	vault := metadataDispatchVault()
	vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	return DatabaseProviderSelection{Scope: scope, TargetID: "target", ClusterID: "cluster", ComponentID: "database-client",
		ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001", AssignmentGeneration: 1, SpecRevision: 2,
		SpecDigest: "sha256:" + strings.Repeat("a", 64), Vault: vault}
}

func directoryWireProfile(until time.Time) databaseProviderProfile {
	return databaseProviderProfile{
		ProviderNamespaceUID: "00000000-0000-4000-8000-000000000002", ValidUntil: until,
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: "00000000-0000-4000-8000-000000000003",
			NamespaceID: "provider", MountAccessor: "kv_provider"},
	}
}

func directoryWireJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func directoryWireTLS(t *testing.T, bind func(NativeDatabaseProviderRuntime) http.Handler) (string, ownerhttp.Config, tls.Certificate, *x509.CertPool) {
	t.Helper()
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	const writerURI, callerURI = "spiffe://provider.example/writer", "spiffe://provider.example/metadata"
	writer := effectTestCertificate(t, directory, caFile, caKey, "profile-writer", writerURI, x509.ExtKeyUsageServerAuth, 141)
	caller := effectTestCertificate(t, directory, caFile, caKey, "profile-caller", callerURI, x509.ExtKeyUsageClientAuth, 142)
	otherWriter := effectTestCertificate(t, directory, caFile, caKey, "other-writer", writerURI, x509.ExtKeyUsageServerAuth, 143)
	otherCaller := effectTestCertificate(t, directory, caFile, caKey, "other-caller", callerURI, x509.ExtKeyUsageClientAuth, 144)
	pair, err := tls.LoadX509KeyPair(caller.CertificateFile, caller.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	otherPair, err := tls.LoadX509KeyPair(otherCaller.CertificateFile, otherCaller.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	config := NativeDatabaseProviderRuntime{
		PeerURI: callerURI, PeerSPKI: sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo),
		Listen: ControllerListener{Address: "127.0.0.1:1", CertificateFile: writer.CertificateFile,
			KeyFile: writer.KeyFile, ClientCAFile: caFile},
	}
	server, err := databaseProviderProbeListener(config)
	if err != nil {
		t.Fatal(err)
	}
	testServer := httptest.NewUnstartedServer(bind(config))
	testServer.TLS = server.TLSConfig
	testServer.Config.ErrorLog = server.ErrorLog
	testServer.StartTLS()
	t.Cleanup(testServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.TLSConfig.Certificates[0].Leaf)
	other, err := tls.LoadX509KeyPair(otherWriter.CertificateFile, otherWriter.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(other.Leaf)
	return testServer.URL, ownerhttp.Config{Origin: testServer.URL, PeerURI: writerURI, ClientCertificate: pair, RootCAs: roots}, otherPair, otherRoots
}

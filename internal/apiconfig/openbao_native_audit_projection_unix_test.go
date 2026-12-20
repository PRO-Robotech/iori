//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestAssignmentDatabaseOpenBaoAuditRequiresRuntimeFactory(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	cfg.AccountTemplate.InstallationWorkload.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{
		InfraNamespaceUID: uuid.NewString(), RequiredPlatforms: []string{"linux/amd64"},
	}
	cfg.DatabaseOpenBaoAudit = &assignmentDatabaseOpenBaoAudit{}
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if runtime != nil {
		runtime.Close()
	}
	if runtime != nil || err == nil || !strings.Contains(err.Error(), "requires the installed native database order factory") {
		t.Fatalf("audit was accepted without the native runtime factory: %v", err)
	}
}

func TestOpenBaoNativeAuditProjectionPinsBothTLSIdentitiesAndBindsTheAssignment(t *testing.T) {
	const (
		serverURI = "spiffe://audit.example/openbao-projection"
		clientURI = "spiffe://audit.example/iori-database-reader"
	)
	fixture := newAssignmentDatabaseOwnerFixture(t)
	owner := &fixture.session.Runtime.Owner
	bao := &owner.OpenBao
	bao.Broker.AuditClock.Source = dbordereffect.OpenBaoAuditSource{DeviceID: "audit-device", DeviceEpoch: uuid.NewString(), NamespaceID: "namespace", MountAccessor: "kv_binding"}
	bao.Broker.ServerSPKISHA256 = sha256.Sum256([]byte("independent OpenBao server"))
	bao.Enrollment.Generation = uuid.NewString()
	if !pinAssignmentDatabaseOpenBao(owner, owner.Registry.Vault) {
		t.Fatal("could not set up the assignment's audit source")
	}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: fixture.scope, RequestID: "primary"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	binding, err := owner.Registry.ExpectedBinding(order.Key)
	if err != nil {
		t.Fatal(err)
	}
	hash := func(c string) string { return "hmac-sha256:" + strings.Repeat(c, 64) }
	now := time.Now().UTC()
	q := dbordereffect.OpenBaoAuditProjectionQuery{
		Audit: dbordereffect.OpenBaoBindingAuditQuery{Source: bao.Observer.Audit, Target: dbordereffect.OpenBaoBindingTarget{Vault: owner.Registry.Vault, Binding: binding},
			BrokerRequestID: uuid.NewString(), AccessorHash: hash("a"), CorrelationHash: hash("b")},
		Order: order, Enrollment: databaseidentity.OpenBaoEnrollment{Generation: bao.Enrollment.Generation, NamespaceID: "namespace", MountAccessor: "kv_binding"},
		DispatchedAt: now.Add(-time.Second), WriteBefore: now.Add(time.Second),
	}
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	serverTLS := effectTestCertificate(t, dir, ca, caKey, "projection-server", serverURI, x509.ExtKeyUsageServerAuth, 141)
	clientTLS := effectTestCertificate(t, dir, ca, caKey, "projection-client", clientURI, x509.ExtKeyUsageClientAuth, 142)
	foreignTLS := effectTestCertificate(t, dir, ca, caKey, "wrong-reader-key", clientURI, x509.ExtKeyUsageClientAuth, 143)
	wrongURI := effectTestCertificate(t, dir, ca, caKey, "wrong-reader-uri", "spiffe://audit.example/foreign", x509.ExtKeyUsageClientAuth, 144)
	listener := effectTestListener(t)
	cfg := openBaoAuditProjectionConfig{Version: 1, Timeout: Duration(2 * time.Second), PeerURI: clientURI, PeerSPKISHA256: openBaoProjectionTestSPKI(t, clientTLS),
		InstallationID: fixture.scope.InstallationID, VaultOrigin: owner.Registry.Vault.Origin, KVMount: owner.Registry.Vault.KVMount,
		VaultPathPrefix: owner.Registry.VaultPathPrefix, DeviceID: q.Audit.Source.DeviceID, DeviceEpoch: q.Audit.Source.DeviceEpoch, ClockUncertainty: "0s",
		Listen: ControllerListener{Address: listener.Addr().String(), CertificateFile: serverTLS.CertificateFile, KeyFile: serverTLS.KeyFile, ClientCAFile: ca}}
	if policy, err := cfg.policy(); err != nil || !policy.Allows(q) {
		t.Fatalf("projection config did not enroll the assigned query: %v", err)
	}
	server, err := cfg.listener()
	if err != nil {
		t.Fatal(err)
	}
	var projected atomic.Int32
	var coverageReady atomic.Bool
	coverageReady.Store(true)
	nativeID := uuid.NewString()
	currentNonce, currentRead := uuid.NewString(), uuid.NewString()
	projectCurrent := func(_ context.Context, proof assignmentOpenBaoV2ControlProof) (openBaoCurrentAuditProjectionResponse, error) {
		if proof.Request.Nonce != currentNonce || proof.DatabaseBindingControlResult == nil || !proof.Revalidated {
			return openBaoCurrentAuditProjectionResponse{}, dborderowner.ErrDenied
		}
		return openBaoCurrentAuditProjectionResponse{Nonce: currentNonce, ReadID: currentRead,
			Facts: dbordereffect.OpenBaoCurrentAuditResult{CreatedAt: now, ObservedAt: time.Now().UTC(),
				CAHash: hash("d"), DSNHash: hash("e")}}, nil
	}
	server.Handler = cfg.handler(func(_ context.Context, request dbordereffect.OpenBaoAuditProjectionRequest) (dbordereffect.OpenBaoAuditProjectionResponse, error) {
		projected.Add(1)
		if request.Query != q {
			return dbordereffect.OpenBaoAuditProjectionResponse{}, dborderowner.ErrDenied
		}
		raw, err := json.Marshal(request)
		if err != nil {
			return dbordereffect.OpenBaoAuditProjectionResponse{}, err
		}
		bound := sha256.Sum256(append([]byte("iori/database/openbao/native-audit-projection/v1\x00"), raw...))
		return dbordereffect.OpenBaoAuditProjectionResponse{Version: request.Version, Challenge: request.Challenge, RequestDigest: fmt.Sprintf("sha256:%x", bound),
			CoveredFrom: now.Add(-time.Minute), ObservedAt: time.Now().UTC(), Facts: dbordereffect.OpenBaoAuditProjectionFacts{
				NativeRequestID: nativeID, Version: "1", RequestedAt: now, CompletedAt: now, CreatedTimeHash: hash("c"), CAHash: hash("d"), DSNHash: hash("e"),
			}}, nil
	}, func(context.Context) (time.Time, time.Time, error) {
		if !coverageReady.Load() {
			return time.Time{}, time.Time{}, dborderowner.ErrUnavailable
		}
		return now.Add(-time.Minute), time.Now().UTC(), nil
	}, projectCurrent)
	effectTestServe(t, server, listener)
	profile := assignmentDatabaseOpenBaoAudit{Owner: ReadOwner{Origin: "https://" + listener.Addr().String(), PeerURI: serverURI, TLS: clientTLS},
		PeerSPKISHA256: openBaoProjectionTestSPKI(t, serverTLS)}
	claims := func() *controllerEndpointClaims {
		return &controllerEndpointClaims{origins: make(map[string]bool), identities: make(map[string]bool)}
	}
	coverageReader, err := profile.open(time.Second, claims())
	if err != nil {
		t.Fatal(err)
	}
	currentQuery := dbordereffect.OpenBaoCurrentHashQuery{NativeRead: dbordereffect.OpenBaoCurrentAuditRead{RequestID: currentRead}}
	currentProof := assignmentOpenBaoV2ControlProof{Request: kindidentity.DatabaseBindingControlRequest{Nonce: currentNonce},
		DatabaseBindingControlResult: &kindidentity.DatabaseBindingControlResult{Revalidated: true, ValidUntil: time.Now().Add(time.Second)}}
	current, err := coverageReader.readCurrent(t.Context(), currentQuery, currentProof)
	if err != nil || current.Query != currentQuery || !current.CreatedAt.Equal(now) || current.CAHash != hash("d") || current.DSNHash != hash("e") {
		t.Fatalf("the exact mTLS client could not project native read evidence: %v", err)
	}
	foreignCurrent := profile
	foreignCurrent.Owner.TLS = foreignTLS
	rejected, err := foreignCurrent.open(time.Second, claims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rejected.readCurrent(t.Context(), currentQuery, currentProof); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("another mTLS key read a current hash: %v", err)
	}
	witness := *owner
	witness.OpenBao.ConfirmAuditEnrollment = func(context.Context, dbordereffect.OpenBaoBindingEnrollmentReadback) (time.Time, error) {
		return time.Now().Add(time.Second), nil
	}
	if err := coverageReader.bind(t.Context(), &witness); err != nil {
		t.Fatal(err)
	}
	readback := dbordereffect.OpenBaoBindingEnrollmentReadback{Enrollment: q.Enrollment}
	readback.Lease.Query.Source = q.Audit.Source
	readback.Lease.Query.Claim.Request.Intent.Order = order
	if until, err := witness.OpenBao.ConfirmAuditEnrollment(t.Context(), readback); err != nil || !time.Now().Before(until) {
		t.Fatalf("a live exact enrollment could not confirm audit coverage: %v", err)
	}
	changedEpoch := readback
	changedEpoch.Lease.Query.Source.DeviceEpoch = uuid.NewString()
	if _, err := witness.OpenBao.ConfirmAuditEnrollment(t.Context(), changedEpoch); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("another audit epoch obtained pre-dispatch coverage: %v", err)
	}
	coverageReady.Store(false)
	if until, err := witness.OpenBao.ConfirmAuditEnrollment(t.Context(), readback); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() {
		t.Fatalf("the live OpenBao sink alone authorized an effect after projection withdrawal: %v", err)
	}
	coverageReady.Store(true)
	lease, withdraw := context.WithCancel(t.Context())
	defer withdraw()
	read := func(profile assignmentDatabaseOpenBaoAudit) func(context.Context, dbordereffect.OpenBaoAuditProjectionQuery) (dbordereffect.OpenBaoAuditProjectionFacts, error) {
		t.Helper()
		reader, err := profile.open(time.Second, claims())
		if err != nil {
			t.Fatal(err)
		}
		w := *fixture.workload
		w.databaseOpenBaoAudit = reader
		runtime, err := w.databaseOrderOwnerRuntime(lease, fixture.cfg, fixture.scope, fixture.session)
		if err != nil {
			t.Fatal(err)
		}
		return runtime.Owner.OpenBao.Observer.ReadAuditProjection
	}
	reader := read(profile)
	facts, err := reader(t.Context(), q)
	if err != nil || facts.NativeRequestID != nativeID || bao.Observer.ReadAuditProjection != nil {
		t.Fatalf("the assigned runtime lacked independent projected audit evidence: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*assignmentDatabaseOpenBaoAudit)
	}{
		{"wrong server key", func(p *assignmentDatabaseOpenBaoAudit) {
			p.PeerSPKISHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("wrong")))
		}},
		{"wrong server URI", func(p *assignmentDatabaseOpenBaoAudit) { p.Owner.PeerURI += "-wrong" }},
		{"same CA and URI but wrong client key", func(p *assignmentDatabaseOpenBaoAudit) { p.Owner.TLS = foreignTLS }},
		{"another client identity", func(p *assignmentDatabaseOpenBaoAudit) { p.Owner.TLS = wrongURI }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := profile
			tc.edit(&foreign)
			if facts, err := read(foreign)(t.Context(), q); !errors.Is(err, dborderowner.ErrUnavailable) || facts != (dbordereffect.OpenBaoAuditProjectionFacts{}) {
				t.Fatalf("an unenrolled TLS identity read audit facts: %v", err)
			}
		})
	}
	foreign := q
	foreign.Enrollment.Generation = uuid.NewString()
	if _, err := reader(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("a foreign generation reached the installed projection")
	}
	withdraw()
	if _, err := reader(t.Context(), q); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("a withdrawn assignment retained audit access")
	}
	testOpenBaoProjectionHTTPBoundary(t, profile.Owner, clientTLS, q)
	if projected.Load() != 1 {
		t.Fatalf("projection callback ran %d times, want 1", projected.Load())
	}
}

func testOpenBaoProjectionHTTPBoundary(t *testing.T, owner ReadOwner, clientFiles MTLS, q dbordereffect.OpenBaoAuditProjectionQuery) {
	t.Helper()
	clientTLS, err := clientFiles.Load()
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.MinVersion = tls.VersionTLS13
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true, ExpectContinueTimeout: time.Second}, Timeout: time.Second}
	packet := dbordereffect.OpenBaoAuditProjectionRequest{Version: 1, Challenge: uuid.NewString(), RequestedAt: time.Now().UTC(), Query: q}
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, header string
		body                       []byte
		status                     int
	}{
		{"other route", http.MethodPost, "/v1/sys/audit", "", body, http.StatusNotFound},
		{"extra query parameters", http.MethodPost, openBaoAuditProjectionPath + "?raw=true", "", body, http.StatusNotFound},
		{"GET", http.MethodGet, openBaoAuditProjectionPath, "", body, http.StatusMethodNotAllowed},
		{"OpenBao token", http.MethodPost, openBaoAuditProjectionPath, "X-Vault-Token", body, http.StatusForbidden},
		{"bearer", http.MethodPost, openBaoAuditProjectionPath, "Authorization", body, http.StatusForbidden},
		{"cookie", http.MethodPost, openBaoAuditProjectionPath, "Cookie", body, http.StatusForbidden},
		{"oversized body", http.MethodPost, openBaoAuditProjectionPath, "", make([]byte, dbordereffect.OpenBaoAuditProjectionLimit+1), http.StatusRequestEntityTooLarge},
		{"unknown version", http.MethodPost, openBaoAuditProjectionPath, "", bytes.Replace(body, []byte(`"version":1`), []byte(`"version":2`), 1), http.StatusBadRequest},
		{"unknown member", http.MethodPost, openBaoAuditProjectionPath, "", append(bytes.Clone(body[:len(body)-1]), []byte(`,"file":"/bao/data/storage"}`)...), http.StatusBadRequest},
		{"repeated member", http.MethodPost, openBaoAuditProjectionPath, "", append(bytes.Clone(body[:len(body)-1]), []byte(`,"version":1}`)...), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, owner.Origin+tc.path, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if req.ContentLength > dbordereffect.OpenBaoAuditProjectionLimit {
				// Read the early 413 without sending the rejected body.
				req.Header.Set("Expect", "100-continue")
			}
			if tc.header != "" {
				req.Header.Set(tc.header, "test-credential")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status || len(raw) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("HTTP boundary returned status %d and %d bytes: %v", resp.StatusCode, len(raw), err)
			}
		})
	}
}

func openBaoProjectionTestSPKI(t *testing.T, files MTLS) string {
	t.Helper()
	config, err := files.Load()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(config.Certificates[0].Leaf.RawSubjectPublicKeyInfo))
}

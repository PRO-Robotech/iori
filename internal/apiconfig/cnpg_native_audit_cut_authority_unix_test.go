//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestCNPGNativeAuditAuthoritySeparatesIntakeAndArmedCoverage(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	probe, err := NewCNPGNativeAuditArmProbe(f.readerEndpoint, f.config.epoch(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ops := func(path string, want int) {
		t.Helper()
		response := httptest.NewRecorder()
		f.authority.serveOps(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != want || response.Body.Len() != 0 {
			t.Fatalf("ops %s status %d, want %d", path, response.Code, want)
		}
	}
	ops("/readyz", http.StatusNoContent)
	ops(cnpgAuditArmedPath, http.StatusNotFound)
	if err := probe(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("empty intake was reported armed: %v", err)
	}
	if _, _, err := f.reader.readCut(t.Context(), f.query); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unarmed authority accepted a cut: %v", err)
	}
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditChallengePath, cnpgAuditChallengeRequest{Version: 1}, http.StatusNoContent)
	f.armAndDeliver(t)
	if err := probe(t.Context()); err != nil {
		t.Fatalf("enrolled coverage was not reported armed: %v", err)
	}
	op := cnpgAuditArmedRequest{Version: 1, Epoch: f.config.epoch()}
	op.Epoch.APIServer.UID = "00000000-0000-4000-8000-000000000090"
	f.expect(t, f.readerClient, f.readerURL+cnpgAuditArmedPath, op, http.StatusForbidden)
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditArmedPath, op, http.StatusNotFound)
	// Replacing the path must permanently close the epoch, even if the
	// original protected file is moved back afterward.
	original := filepath.Join(filepath.Dir(f.config.AuditFile), "old-audit.jsonl")
	if err := os.Rename(f.config.AuditFile, original); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.config.AuditFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := probe(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("rotated audit sink was reported armed: %v", err)
	}
	if err := os.Rename(original, f.config.AuditFile); err != nil {
		t.Fatal(err)
	}
	ops("/readyz", http.StatusServiceUnavailable)
	ops("/livez", http.StatusNoContent)
}

func TestCNPGNativeAuditAuthorityServesVerifiedCutToAssignmentReader(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	prefixBytes, event := f.armAndDeliver(t)
	var gotCut dbordereffect.CNPGNativeAuditCut
	source, err := dbordereffect.NewCNPGNativeAuditSource(dbordereffect.CNPGNativeAuditSourceConfig{
		APIServer: f.config.epoch().APIServer, Namespace: f.query.Create.Target.NamespaceTarget,
		Path: f.config.AuditFile, CutPublicKey: f.signingPublic,
		ReadCut: func(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery) (dbordereffect.CNPGNativeAuditCut, []byte, error) {
			cut, signature, err := f.reader.readCut(ctx, query)
			gotCut = cut
			return cut, signature, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		batch dbordereffect.CNPGCreateAuditBatch
		err   error
	}
	resultCh := make(chan result, 1)
	go func() {
		batch, err := source.ReadCreateAudit(t.Context(), f.query.Create)
		resultCh <- result{batch: batch, err: err}
	}()
	offer := f.awaitChallenge(t)
	if offer.Epoch != f.config.epoch() || !jwsv1.ValidJTI(offer.Challenge) || !jwsv1.ValidJTI(offer.ExchangeID) || offer.Version != 1 {
		t.Fatalf("unexpected lifecycle offer: %+v", offer)
	}
	select {
	case got := <-resultCh:
		t.Fatalf("cut completed before lifecycle confirmation: %v", got.err)
	default:
	}
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditChallengePath, cnpgAuditChallengeRequest{Version: 1}, http.StatusNoContent)
	barrier := f.barrier(offer)
	wrongTicket := barrier
	wrongTicket.ExchangeID = f.query.Challenge
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, wrongTicket, http.StatusConflict)
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, barrier, http.StatusNoContent)
	got := <-resultCh
	if got.err != nil || len(got.batch.Events) != 1 || !bytes.Equal(got.batch.Events[0], event) || gotCut.Query.Challenge != offer.Challenge ||
		gotCut.PrefixBytes != len(prefixBytes) || gotCut.PrefixSHA256 != sha256.Sum256(prefixBytes) || !gotCut.CoveredThrough.Equal(barrier.Barrier.DrainedAt) {
		t.Fatalf("reader did not receive the exact signed file and selector: cut=%+v, err=%v", gotCut, got.err)
	}
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, barrier, http.StatusConflict)
}

func TestCNPGNativeAuditAuthoritySuppliesQualificationThroughItsVerifiedBarrier(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	armed := time.Now().UTC().Add(-8 * time.Second)
	started := armed.Add(4 * time.Second).Truncate(time.Microsecond)
	create := f.query.Create
	baseURI := "/apis/postgresql.cnpg.io/v1/namespaces/" + create.Target.Namespace + "/clusters?"
	query := dbordereffect.CNPGQualificationAuditQuery{Target: create.Target,
		RequestURI: baseURI + "dryRun=All&fieldManager=iori-db-qualify-v1-" + create.CNPGAttemptID + "&fieldValidation=Strict",
		AuditID:    "00000000-0000-4000-8000-000000000021", StartedAt: started, FinishedAt: started.Add(time.Millisecond)}
	prefix, event := assignmentDatabaseAuditEvents(create, started)
	createURI := baseURI + "fieldManager=iori-db-create-v1-" + create.CNPGAttemptID + "&fieldValidation=Strict"
	prefix = bytes.ReplaceAll(prefix, []byte(createURI), []byte(query.RequestURI))
	event = bytes.ReplaceAll(event, []byte(createURI), []byte(query.RequestURI))
	f.armAndDeliverPrefix(t, armed, prefix)
	cut := dbordereffect.CNPGNativeAuditCutQuery{APIServer: f.config.epoch().APIServer, Challenge: f.query.Challenge, Qualification: query}
	f.expect(t, f.readerClient, f.readerURL+assignmentDatabaseAuditPath, assignmentDatabaseAuditRequest{Version: 1, Query: cut}, http.StatusBadRequest)
	foreign := cut
	foreign.Qualification.Target.NamespaceUID = "00000000-0000-4000-8000-000000000091"
	if _, _, err := f.authority.readQualificationCut(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("foreign qualification scope entered the audit fence: %v", err)
	}
	type result struct {
		batch dbordereffect.CNPGQualificationAuditBatch
		err   error
	}
	results := make(chan result, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() {
		batch, err := f.authority.qualificationAudit(f.config.AuditFile, f.signingPublic)(ctx, query)
		results <- result{batch: batch, err: err}
	}()
	barrier := f.barrier(f.awaitChallenge(t))
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, barrier, http.StatusNoContent)
	got := <-results
	if got.err != nil || got.batch.Namespace != query.Target.NamespaceTarget || len(got.batch.Events) != 1 ||
		!bytes.Equal(got.batch.Events[0], event) {
		t.Fatalf("the capture did not read the exact verified audit prefix: %v", got.err)
	}
}

func TestCNPGNativeAuditAuthorityRejectsUnverifiedBarrier(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*cnpgAuditBarrierRequest)
	}{
		{"other challenge", func(r *cnpgAuditBarrierRequest) { r.Barrier.Challenge = "00000000-0000-4000-8000-000000000081" }},
		{"other process", func(r *cnpgAuditBarrierRequest) {
			r.Barrier.Epoch.APIServer.UID = "00000000-0000-4000-8000-000000000081"
		}},
		{"before offer", func(r *cnpgAuditBarrierRequest) { r.Barrier.DrainedAt = r.Barrier.DrainedAt.Add(-4 * time.Second) }},
		{"missing metrics", func(r *cnpgAuditBarrierRequest) { r.Barrier.Metrics = nil }},
		{"incomplete prefix", func(r *cnpgAuditBarrierRequest) { r.Barrier.Metrics.Events++ }},
		{"discontinuity", func(r *cnpgAuditBarrierRequest) { r.Barrier.Discontinuity = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
			f.armAndDeliver(t)
			result := f.startRead(t.Context())
			barrier := f.barrier(f.awaitChallenge(t))
			tc.change(&barrier)
			f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, barrier, http.StatusServiceUnavailable)
			if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("unverified lifecycle barrier returned %v", err)
			}
			f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, barrier, http.StatusConflict)
		})
	}
}

func TestCNPGNativeAuditAuthorityInvalidatesCancelledExchange(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	f.armAndDeliver(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := f.startRead(ctx)
	old := f.barrier(f.awaitChallenge(t))
	// A second observer cannot acquire another fence while this exchange is pending.
	if _, _, err := f.reader.readCut(t.Context(), f.query); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("overlapping request returned %v", err)
	}
	cancel()
	if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("cancelled read returned %v", err)
	}
	// Probe the old slot without racing the HTTP server's observation of TCP closure.
	stale := old
	stale.Barrier.DrainedAt = stale.Barrier.DrainedAt.Add(-4 * time.Second)
	status, body, err := cnpgAuditTestPost(t.Context(), f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, auditFixtureJSON(t, stale))
	if (status != http.StatusConflict && status != http.StatusServiceUnavailable) || len(body) != 0 || err != nil {
		t.Fatalf("cancelled lifecycle confirmation returned %d (%v)", status, err)
	}
	next := f.startRead(t.Context())
	offer := f.awaitChallenge(t)
	if offer.ExchangeID == old.ExchangeID || offer.Challenge != old.Barrier.Challenge {
		t.Fatal("new exchange did not get an independent ticket for the repeated caller challenge")
	}
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, old, http.StatusConflict)
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditBarrierPath, f.barrier(offer), http.StatusNoContent)
	if err := <-next; err != nil {
		t.Fatal(err)
	}
}

func TestCNPGNativeAuditAuthorityExpiresUnconfirmedExchange(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 300*time.Millisecond)
	f.armAndDeliver(t)
	result := f.startRead(t.Context())
	offer := f.awaitChallenge(t)
	if wait := time.Until(offer.Deadline); wait > 300*time.Millisecond || wait <= 0 {
		t.Fatalf("lifecycle offer has an invalid deadline: %v", wait)
	}
	select {
	case err := <-result:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("expired exchange returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authority waited for a barrier beyond its deadline")
	}
}

func TestCNPGNativeAuditAuthorityRejectsOverlappingEnrollment(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	for _, tc := range []struct {
		name   string
		change func(*cnpgAuditAuthorityConfig)
	}{
		{"serving address", func(cfg *cnpgAuditAuthorityConfig) { cfg.Events.Listen.Address = cfg.Reader.Listen.Address }},
		{"caller URI", func(cfg *cnpgAuditAuthorityConfig) { cfg.Lifecycle.PeerURI = cfg.Reader.PeerURI }},
		{"caller key", func(cfg *cnpgAuditAuthorityConfig) { cfg.Lifecycle.PeerSPKI = cfg.Reader.PeerSPKI }},
		{"serving key", func(cfg *cnpgAuditAuthorityConfig) {
			cfg.Events.Listen.KeyFile, cfg.Events.Listen.CertificateFile = cfg.Reader.Listen.KeyFile, cfg.Reader.Listen.CertificateFile
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.config
			tc.change(&cfg)
			if _, _, err := cfg.open(); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("overlapping roles returned %v", err)
			}
		})
	}
}

func TestCNPGNativeAuditAuthoritySeparatesTLSRolesAndRejectsForeignPackets(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 3*time.Second)
	cutURL := f.readerURL + assignmentDatabaseAuditPath
	challengeURL := f.lifecycleURL + cnpgAuditChallengePath
	wire := auditFixtureJSON(t, assignmentDatabaseAuditRequest{Version: 1, Query: f.query})
	for _, tc := range []struct {
		name   string
		client *http.Client
		url    string
	}{
		{"reader on lifecycle socket", f.readerClient, challengeURL},
		{"lifecycle on reader socket", f.lifecycleClient, cutURL},
		{"webhook on reader socket", f.eventsClient, cutURL},
		{"same URI with different key", f.unpinnedClient, cutURL},
		{"no client certificate", f.noCertificateClient, cutURL},
		{"TLS 1.2", f.oldTLSClient, cutURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if status, _, err := cnpgAuditTestPost(t.Context(), tc.client, tc.url, wire); status != 0 || err == nil {
				t.Fatalf("foreign TLS peer reached HTTP: %d, %v", status, err)
			}
		})
	}
	foreign := f.query
	foreign.Create.Target.NamespaceUID = "00000000-0000-4000-8000-000000000099"
	for _, tc := range []struct {
		name, url, method, content string
		body                       []byte
		status                     int
	}{
		{"other path", f.readerURL + cnpgAuditBarrierPath, "POST", "application/json", wire, http.StatusNotFound},
		{"cut on lifecycle socket", f.lifecycleURL + assignmentDatabaseAuditPath, "POST", "application/json", wire, http.StatusNotFound},
		{"query string", cutURL + "?", "POST", "application/json", wire, http.StatusNotFound},
		{"escaped path", strings.Replace(cutURL, "native", "n%61tive", 1), "POST", "application/json", wire, http.StatusNotFound},
		{"get", cutURL, "GET", "application/json", wire, http.StatusMethodNotAllowed},
		{"incorrect media type", cutURL, "POST", "text/plain", wire, http.StatusUnsupportedMediaType},
		{"oversize", cutURL, "POST", "application/json", bytes.Repeat([]byte{'a'}, assignmentDatabaseAuditLimit+1), http.StatusRequestEntityTooLarge},
		{"duplicate member", cutURL, "POST", "application/json", append([]byte(`{"version":1,`), wire[1:]...), http.StatusBadRequest},
		{"body tries to carry a barrier", cutURL, "POST", "application/json", append([]byte(`{"barrier":{},`), wire[1:]...), http.StatusBadRequest},
		{"trailing body", cutURL, "POST", "application/json", append(bytes.Clone(wire), ' '), http.StatusBadRequest},
		{"foreign namespace", cutURL, "POST", "application/json", auditFixtureJSON(t, assignmentDatabaseAuditRequest{Version: 1, Query: foreign}), http.StatusForbidden},
		{"version", cutURL, "POST", "application/json", auditFixtureJSON(t, assignmentDatabaseAuditRequest{Version: 2, Query: f.query}), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := f.readerClient
			if tc.name == "cut on lifecycle socket" {
				client = f.lifecycleClient
			}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.url, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tc.content)
			if req.ContentLength > assignmentDatabaseAuditLimit {
				// The server rejects the declared length before reading. Wait
				// for that decision instead of racing its TLS close with a write.
				req.Header.Set("Expect", "100-continue")
			}
			status, body, err := cnpgAuditTestExchange(client, req)
			if status != tc.status || len(body) != 0 || err != nil {
				t.Fatalf("invalid request returned %d (%v), want %d", status, err, tc.status)
			}
		})
	}
	f.expect(t, f.lifecycleClient, challengeURL, cnpgAuditChallengeRequest{Version: 1}, http.StatusNoContent)
}

func TestCNPGNativeAuditPacketRejectsExcessBytes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		declared  int64
		remaining int
	}{
		{"declared over limit", assignmentDatabaseAuditLimit + 1, assignmentDatabaseAuditLimit + 1},
		{"excess while reading", assignmentDatabaseAuditLimit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := bytes.NewReader(bytes.Repeat([]byte{'a'}, assignmentDatabaseAuditLimit+1))
			req := httptest.NewRequest(http.MethodPost, assignmentDatabaseAuditPath, data)
			req.ContentLength = tc.declared
			req.Header.Set("Content-Type", "application/json")
			resp := httptest.NewRecorder()
			var into assignmentDatabaseAuditRequest
			if readCNPGNativeAuditPacket(resp, req, &into) || resp.Code != http.StatusRequestEntityTooLarge || resp.Body.Len() != 0 || data.Len() != tc.remaining {
				t.Fatalf("unexpected size decision: HTTP %d, body %d, unread %d", resp.Code, resp.Body.Len(), data.Len())
			}
		})
	}
}

type cnpgNativeAuditAuthorityFixture struct {
	config                                            cnpgAuditAuthorityConfig
	authority                                         *cnpgAuditCutAuthority
	query                                             dbordereffect.CNPGNativeAuditCutQuery
	reader                                            *assignmentDatabaseOrderAuditReader
	readerEndpoint                                    AssignmentDatabaseQualificationEndpoint
	signingPublic                                     ed25519.PublicKey
	readerURL, lifecycleURL, eventsURL                string
	readerClient, lifecycleClient, eventsClient       *http.Client
	unpinnedClient, noCertificateClient, oldTLSClient *http.Client
}

func newCNPGNativeAuditAuthorityFixture(t *testing.T, timeout time.Duration) cnpgNativeAuditAuthorityFixture {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	const sampleURI = "spiffe://audit.fixture/"
	const webhook = "create.iori.fixture"
	var f cnpgNativeAuditAuthorityFixture
	public, private := databaseOrderGuardKey(t)
	f.signingPublic = public
	writer := databaseOrderRuntimeFixture().Owner.CNPG.Writer
	f.config = cnpgAuditAuthorityConfig{Version: 1, Timeout: Duration(timeout), CreateWebhookName: webhook,
		AuditFile: writeFile(t, dir, "audit.jsonl", nil, 0600), CutKeyFile: writeFile(t, dir, "key.seed", private.Seed(), 0600),
		ConfigurationSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("audit policy and sinks"))),
		APIServer: cnpgAuditAPIServerFile{Origin: "https://apiserver.fixture.test", UID: "00000000-0000-4000-8000-000000000071",
			SPKISHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("api server key")))},
		Namespace: cnpgAuditNamespaceFile{InstallationID: writer.Namespace.Scope.InstallationID, ClusterID: writer.Namespace.ClusterID,
			Name: writer.Namespace.Namespace, UID: writer.Namespace.NamespaceUID},
	}
	f.query = dbordereffect.CNPGNativeAuditCutQuery{
		APIServer: f.config.epoch().APIServer, Challenge: "00000000-0000-4000-8000-000000000075",
		Create: dbordereffect.CNPGCreateAuditQuery{
			Target:      dbordereffect.CreateTarget{NamespaceTarget: writer.Namespace, Kind: "Cluster", Resource: "clusters", Name: "database"},
			WebhookName: webhook, AdmissionUID: "00000000-0000-4000-8000-000000000073", CNPGAttemptID: "00000000-0000-4000-8000-000000000074",
		},
	}
	ports := []*cnpgAuditPortFile{&f.config.Reader, &f.config.Lifecycle, &f.config.Events}
	urls := []*string{&f.readerURL, &f.lifecycleURL, &f.eventsURL}
	clients := []**http.Client{&f.readerClient, &f.lifecycleClient, &f.eventsClient}
	listeners := make([]net.Listener, len(ports))
	var cutClientFiles MTLS
	for i, name := range []string{"reader", "lifecycle", "events"} {
		serving := effectTestCertificate(t, dir, ca, caKey, "server-"+name, sampleURI+"server-"+name, x509.ExtKeyUsageServerAuth, int64(i)+100)
		clientFiles := effectTestCertificate(t, dir, ca, caKey, "caller-"+name, sampleURI+"caller-"+name, x509.ExtKeyUsageClientAuth, int64(i)+110)
		certificate, err := loadKeyPair(clientFiles.CertificateFile, clientFiles.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = effectTestListener(t)
		*urls[i] = "https://" + listeners[i].Addr().String()
		*ports[i] = cnpgAuditPortFile{Listen: ControllerListener{Address: listeners[i].Addr().String(),
			CertificateFile: serving.CertificateFile, KeyFile: serving.KeyFile, ClientCAFile: ca},
			PeerURI: sampleURI + "caller-" + name, PeerSPKI: fmt.Sprintf("%x", sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo))}
		*clients[i] = cnpgAuditTestClient(t, roots, tls.VersionTLS13, certificate)
		if i == 0 {
			cutClientFiles = clientFiles
			serverCertificate, err := loadKeyPair(serving.CertificateFile, serving.KeyFile)
			if err != nil {
				t.Fatal(err)
			}
			f.readerEndpoint = AssignmentDatabaseQualificationEndpoint{
				Owner:          ReadOwner{Origin: f.readerURL, PeerURI: sampleURI + "server-reader", TLS: clientFiles},
				PeerSPKISHA256: fmt.Sprintf("%x", sha256.Sum256(serverCertificate.Leaf.RawSubjectPublicKeyInfo)),
			}
			f.oldTLSClient = cnpgAuditTestClient(t, roots, tls.VersionTLS12, certificate)
		}
	}
	foreign := effectTestCertificate(t, dir, ca, caKey, "foreign", f.config.Reader.PeerURI, x509.ExtKeyUsageClientAuth, 120)
	foreignCertificate, err := loadKeyPair(foreign.CertificateFile, foreign.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	f.unpinnedClient = cnpgAuditTestClient(t, roots, tls.VersionTLS13, foreignCertificate)
	f.noCertificateClient = cnpgAuditTestClient(t, roots, tls.VersionTLS13)
	servers, authority, err := f.config.open()
	if err != nil {
		t.Fatal(err)
	}
	f.authority = authority
	t.Cleanup(func() { _ = authority.coverage.Close() })
	for i, server := range servers {
		effectTestServe(t, server, listeners[i])
	}
	profile := assignmentDatabaseOrderAudit{Owner: ReadOwner{Origin: f.readerURL, PeerURI: sampleURI + "server-reader", TLS: cutClientFiles},
		AuditFile: f.config.AuditFile, CutPublicKey: base64.RawURLEncoding.EncodeToString(public)}
	f.reader, err = profile.open(4*time.Second, &controllerEndpointClaims{origins: make(map[string]bool), identities: make(map[string]bool)})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f cnpgNativeAuditAuthorityFixture) startRead(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() {
		_, _, err := f.reader.readCut(ctx, f.query)
		result <- err
	}()
	return result
}

func (f cnpgNativeAuditAuthorityFixture) armAndDeliver(t *testing.T) ([]byte, []byte) {
	t.Helper()
	started := time.Now().UTC().Add(-2 * time.Second)
	prefix, event := assignmentDatabaseAuditEvents(f.query.Create, started.Add(time.Second))
	f.armAndDeliverPrefix(t, started, prefix)
	return prefix, event
}

func (f cnpgNativeAuditAuthorityFixture) armAndDeliverPrefix(t *testing.T, started time.Time, prefix []byte) {
	t.Helper()
	f.expect(t, f.lifecycleClient, f.lifecycleURL+cnpgAuditArmPath, cnpgAuditArmRequest{Version: 1,
		Checkpoint: dbordereffect.CNPGNativeAuditCheckpoint{Epoch: f.config.epoch(), DrainedAt: started, Metrics: &dbordereffect.CNPGNativeAuditMetrics{}}}, http.StatusNoContent)
	if err := os.WriteFile(f.config.AuditFile, prefix, 0600); err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(bytes.TrimSuffix(prefix, []byte{'\n'}), []byte{'\n'}) {
		body := []byte(fmt.Sprintf(`{"apiVersion":"audit.k8s.io/v1","kind":"EventList","items":[%s]}`, line))
		status, _, err := cnpgAuditTestPost(t.Context(), f.eventsClient, f.eventsURL+dbordereffect.CNPGNativeAuditWebhookPath, body)
		if status != http.StatusOK || err != nil {
			t.Fatalf("webhook delivery: %d, %v", status, err)
		}
	}
}

func (f cnpgNativeAuditAuthorityFixture) awaitChallenge(t *testing.T) cnpgAuditChallengeResponse {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		status, body, err := cnpgAuditTestPost(ctx, f.lifecycleClient, f.lifecycleURL+cnpgAuditChallengePath, []byte(`{"version":1}`))
		var offer cnpgAuditChallengeResponse
		if status == http.StatusOK && err == nil && decodeDatabaseOwnerPacket(body, &offer) {
			return offer
		}
		if status != http.StatusNoContent || err != nil {
			t.Fatalf("could not poll lifecycle challenge: %d, %v", status, err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("no pending audit challenge")
		case <-tick.C:
		}
	}
}

func (f cnpgNativeAuditAuthorityFixture) barrier(offer cnpgAuditChallengeResponse) cnpgAuditBarrierRequest {
	return cnpgAuditBarrierRequest{Version: 1, ExchangeID: offer.ExchangeID, Barrier: dbordereffect.CNPGNativeAuditBarrier{
		Challenge: offer.Challenge, CNPGNativeAuditCheckpoint: dbordereffect.CNPGNativeAuditCheckpoint{
			Epoch: offer.Epoch, DrainedAt: time.Now().UTC(), Metrics: &dbordereffect.CNPGNativeAuditMetrics{Events: 2},
		},
	}}
}

func (f cnpgNativeAuditAuthorityFixture) expect(t *testing.T, client *http.Client, url string, payload any, want int) {
	t.Helper()
	status, body, err := cnpgAuditTestPost(t.Context(), client, url, auditFixtureJSON(t, payload))
	if status != want || len(body) != 0 || err != nil {
		t.Fatalf("%s returned %d and %d bytes (%v), want %d and empty", url, status, len(body), err, want)
	}
}

func auditFixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func cnpgAuditTestClient(t *testing.T, roots *x509.CertPool, version uint16, keys ...tls.Certificate) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: version, MaxVersion: version, Certificates: keys},
		DisableKeepAlives: true, ExpectContinueTimeout: time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 4 * time.Second}
}

func cnpgAuditTestPost(ctx context.Context, client *http.Client, url string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return cnpgAuditTestExchange(client, req)
}

func cnpgAuditTestExchange(client *http.Client, req *http.Request) (int, []byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	testPeer              = "spiffe://iori.test/controllers/controller-7"
	testObservation       = `"2026-12-05T07:08:09.030000000Z"`
	testPoolObservedAt    = `,"observedAt":` + testObservation
	testPoolInstanceIDs   = `,"instanceIds":["pod-2","pod-1"]`
	testPoolCommandFields = `,"expectedEdgeVersion":"3","commandId":"pool-1"`
	testPublishPoolFields = testPoolObservedAt + testPoolInstanceIDs + testPoolCommandFields
	testRestorePoolFields = testPublishPoolFields + `,"removedAtRevision":"9"`
)

var (
	testDigest = "sha256:" + strings.Repeat("a", 64)
	testFence  = routeledger.Fence{Generation: 7, Revision: 11, TargetsDigest: testDigest, ControllerID: "controller-7"}
	testScope  = routeledger.Scope{InstallationID: "installation", TargetID: "route-target", RouteID: "route-1", RouteVersion: "v1",
		Address: store.Address{AccountID: "account-1", ProjectID: "project-1", ApplicationID: "iap-00000000000000000", EnvironmentID: "ien-00000000000000000"}}
	testTime     = time.Date(2026, 12, 5, 7, 8, 9, 30_000_000, time.UTC)
	testEvidence = "fence-" + strings.Repeat("a", 64)
	testProof    = fenceproof.Proof{Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID},
		Mechanism: "fenced_at_owner", EvidenceRef: testEvidence, Attestation: "signed.payload.signature"}
	testPairJSON  = `{"assignmentGeneration":"7","specRevision":"11","protectedTargetsDigest":"` + testDigest + `"}`
	testProofJSON = `{"target":{"kind":"routes","targetId":"route-target"},"mechanism":"fenced_at_owner","evidenceRef":"` +
		testEvidence + `","attestation":"signed.payload.signature"}`
	testOpenFields = `,"observedAt":` + testObservation + `,"proofs":[` + testProofJSON +
		`,{"target":{"kind":"jobs","targetId":"job-target"},"mechanism":"previous_writer_stopped","evidenceRef":"job-stop","attestation":"signed.job.attestation"}]`
	testWithdrawFields = `,"removedAtRevision":"9","expectedEdgeVersion":"3","commandId":"withdraw-1"`
)

func TestControlDispatchesExactBoundFence(t *testing.T) {
	owner := &ownerStub{}
	handler := testHandler(t, owner, 0)
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		action string
		fields string
		result string
	}{
		{"close-gate", "", `"gate":{"pair":` + testPairJSON + `,"open":false,"edgeVersion":"3"}`},
		{"measure-closed", "", `"measurement":{"closedAt":` + testObservation + `,"evidenceRef":"` + testEvidence + `"}`},
		{"attest-closed", `,"observedAt":` + testObservation, `"proof":` + testProofJSON},
		{"open-gate", testOpenFields, `"gate":{"pair":` + testPairJSON + `,"open":true,"edgeVersion":"3"}`},
		{"read-open", "", `"gate":{"pair":` + testPairJSON + `,"open":true,"edgeVersion":"3"}`},
		{"withdraw", testWithdrawFields, `"edgeVersion":"4"`},
	} {
		t.Run(tc.action, func(t *testing.T) {
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			want := `{"version":1,"action":"` + tc.action + `",` + tc.result + `}`
			if w.Code != http.StatusOK || !equalJSON(w.Body.String(), want) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("got %d %s, want 200 %s", w.Code, w.Body, want)
			}
			if owner.action != tc.action || owner.fence != testFence {
				t.Fatalf("called %s with %+v", owner.action, owner.fence)
			}
		})
	}
	if !owner.observedAt.Equal(testTime) || !owner.barrier.ObservedAt.Equal(testTime) ||
		!reflect.DeepEqual(owner.barrier.Proofs, []fenceproof.Proof{testProof, {
			Target: store.FenceTarget{Kind: "jobs", TargetID: "job-target"}, Mechanism: "previous_writer_stopped",
			EvidenceRef: "job-stop", Attestation: "signed.job.attestation",
		}}) {
		t.Fatalf("unexpected proof submission %+v, attestation time %s", owner.barrier, owner.observedAt)
	}
	if owner.removedAt != 9 || owner.expectedVersion != 3 || owner.commandID != "withdraw-1" {
		t.Fatalf("unexpected withdrawal %d %d %q", owner.removedAt, owner.expectedVersion, owner.commandID)
	}
	owner.openOnClose = true
	w := post(handler, peer, packet("close-gate", ""), nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"open":true`) {
		t.Fatalf("close replay: %d %s", w.Code, w.Body)
	}
}

func TestControlDispatchesExactPoolSelection(t *testing.T) {
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		action    string
		fields    string
		removedAt int64
	}{
		{"publish-pool", testPublishPoolFields, 0},
		{"restore-pool", testRestorePoolFields, 9},
	} {
		t.Run(tc.action, func(t *testing.T) {
			owner := &ownerStub{}
			w := post(testHandler(t, owner, 0), peer, packet(tc.action, tc.fields), nil)
			want := `{"version":1,"action":"` + tc.action + `","edgeVersion":"4"}`
			if w.Code != http.StatusOK || !equalJSON(w.Body.String(), want) {
				t.Fatalf("got %d %s, want 200 %s", w.Code, w.Body, want)
			}
			wantCommand := routeledger.VerifiedPoolCommand{
				Selection:         routeledger.PoolSelection{InstanceIDs: []string{"pod-2", "pod-1"}, ObservedAt: testTime},
				RemovedAtRevision: tc.removedAt, ExpectedEdgeVersion: 3, CommandID: "pool-1",
			}
			if owner.fence != testFence || !reflect.DeepEqual(owner.pool, wantCommand) {
				t.Fatalf("called with fence %+v and command %+v, want %+v and %+v", owner.fence, owner.pool, testFence, wantCommand)
			}
		})
	}
}

func TestControlRejectsInvalidPoolCommands(t *testing.T) {
	owner := &ownerStub{}
	handler := testHandler(t, owner, 0)
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		name   string
		action string
		fields string
	}{
		{"missing selection", "publish-pool", testPoolObservedAt + testPoolCommandFields},
		{"empty selection", "publish-pool", testPoolObservedAt + `,"instanceIds":[]` + testPoolCommandFields},
		{"null selection", "publish-pool", testPoolObservedAt + `,"instanceIds":null` + testPoolCommandFields},
		{"null instance", "publish-pool", testPoolObservedAt + `,"instanceIds":["pod-1",null]` + testPoolCommandFields},
		{"duplicate instance", "publish-pool", strings.Replace(testPublishPoolFields, `"pod-2"`, `"pod\u002d1"`, 1)},
		{"invalid instance ID", "publish-pool", strings.Replace(testPublishPoolFields, `"pod-1"`, `"pod/1"`, 1)},
		{"overlong instance ID", "publish-pool", strings.Replace(testPublishPoolFields, `"pod-1"`, `"`+strings.Repeat("a", 129)+`"`, 1)},
		{"raw backend item", "publish-pool", strings.Replace(testPublishPoolFields, `"pod-1"`, `{"podUid":"pod-1"}`, 1)},
		{"raw backends instead of selection", "publish-pool", testPoolObservedAt + `,"backends":[]` + testPoolCommandFields},
		{"unknown backend field", "restore-pool", testRestorePoolFields + `,"backends":[]`},
		{"scope override", "publish-pool", testPublishPoolFields + `,"scope":{"routeId":"other"}`},
		{"controller override", "restore-pool", testRestorePoolFields + `,"controllerId":"other"`},
		{"duplicate field", "publish-pool", testPublishPoolFields + `,"instanceId\u0073":["pod-3"]`},
		{"missing observation", "publish-pool", testPoolInstanceIDs + testPoolCommandFields},
		{"short observation", "publish-pool", strings.Replace(testPublishPoolFields, `.030000000Z`, `.030Z`, 1)},
		{"submillisecond observation", "restore-pool", strings.Replace(testRestorePoolFields, `.030000000Z`, `.030000001Z`, 1)},
		{"non-UTC observation", "publish-pool", strings.Replace(testPublishPoolFields, `.030000000Z`, `.030000000+00:00`, 1)},
		{"numeric edge version", "publish-pool", strings.Replace(testPublishPoolFields, `:"3"`, `:3`, 1)},
		{"zero edge version", "restore-pool", strings.Replace(testRestorePoolFields, `:"3"`, `:"0"`, 1)},
		{"noncanonical edge version", "restore-pool", strings.Replace(testRestorePoolFields, `:"3"`, `:"03"`, 1)},
		{"missing command ID", "publish-pool", strings.Replace(testPublishPoolFields, `,"commandId":"pool-1"`, "", 1)},
		{"invalid command ID", "restore-pool", strings.Replace(testRestorePoolFields, `"pool-1"`, `"pool/1"`, 1)},
		{"episode on publish", "publish-pool", testRestorePoolFields},
		{"missing episode", "restore-pool", testPublishPoolFields},
		{"numeric episode", "restore-pool", strings.Replace(testRestorePoolFields, `:"9"`, `:9`, 1)},
		{"episode before revision 2", "restore-pool", strings.Replace(testRestorePoolFields, `:"9"`, `:"1"`, 1)},
		{"episode after desired revision", "restore-pool", strings.Replace(testRestorePoolFields, `:"9"`, `:"12"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			if w.Code != http.StatusBadRequest || owner.action != "" {
				t.Fatalf("got %d %s, want 400 without dispatch (got %q)", w.Code, w.Body, owner.action)
			}
		})
	}
}

func TestControlBoundsPoolSelection(t *testing.T) {
	owner := &ownerStub{}
	handler := testHandler(t, owner, 0)
	peer := testTLS(t, testPeer)
	ids := make([]string, 51)
	for i := range ids {
		ids[i] = fmt.Sprintf(`"instance-%d"`, i)
	}
	for _, count := range []int{51, 50, 1} {
		fields := testPoolObservedAt + `,"instanceIds":[` + strings.Join(ids[:count], ",") + `]` + testPoolCommandFields
		w := post(handler, peer, packet("publish-pool", fields), nil)
		if count > 50 {
			if w.Code != http.StatusBadRequest || owner.action != "" {
				t.Fatalf("oversized selection: %d %s", w.Code, w.Body)
			}
		} else if w.Code != http.StatusOK || len(owner.pool.Selection.InstanceIDs) != count {
			t.Fatalf("selection of %d: %d %s", count, w.Code, w.Body)
		}
	}
}

func TestControlRejectsUntrustedPeerAndWireAliases(t *testing.T) {
	owner := &ownerStub{}
	handler := testHandler(t, owner, 0)
	peer := testTLS(t, testPeer)
	unverified := *peer
	unverified.VerifiedChains = nil
	mismatched := *peer
	mismatched.VerifiedChains = testTLS(t, testPeer).VerifiedChains
	expired := testTLS(t, testPeer)
	expired.PeerCertificates[0].NotAfter = time.Now().Add(-time.Hour)
	valid := packet("close-gate", "")
	header := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Add(name, value) }
	}
	const bad = http.StatusBadRequest
	const denied = http.StatusForbidden
	for _, tc := range []struct {
		name   string
		tls    *tls.ConnectionState
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"no TLS", nil, valid, header("X-Forwarded-Client-Cert", testPeer), denied},
		{"unverified", &unverified, valid, nil, denied},
		{"unbound verified chain", &mismatched, valid, nil, denied},
		{"expired verified peer", expired, valid, nil, denied},
		{"other URI", testTLS(t, "spiffe://iori.test/controllers/other"), valid, nil, denied},
		{"other URI cannot publish pool", testTLS(t, "spiffe://iori.test/controllers/other"), packet("publish-pool", testPublishPoolFields), nil, denied},
		{"multiple URI SANs", testTLS(t, testPeer, "spiffe://iori.test/controllers/other"), valid, nil, denied},
		{"query", peer, valid, func(r *http.Request) { r.URL.RawQuery = "controllerId=other" }, bad},
		{"encoded path", peer, valid, func(r *http.Request) { r.URL.RawPath = "/v1/%63ontrol" }, http.StatusNotFound},
		{"get", peer, valid, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"bearer", peer, valid, header("Authorization", "secret"), bad},
		{"proxy credential", peer, valid, header("Proxy-Authorization", "secret"), bad},
		{"cookie", peer, valid, header("Cookie", "auth=secret"), bad},
		{"encoding", peer, valid, header("Content-Encoding", "gzip"), bad},
		{"trailer", peer, valid, func(r *http.Request) { r.Trailer = http.Header{"Cookie": {"auth=secret"}} }, bad},
		{"duplicate content type", peer, valid, header("Content-Type", "application/json"), http.StatusUnsupportedMediaType},
		{"oversize stream", peer, strings.Repeat(" ", 2<<20+1), func(r *http.Request) { r.ContentLength = -1 }, http.StatusRequestEntityTooLarge},
		{"invalid UTF-8", peer, valid + "\xff", nil, bad},
		{"extra document", peer, valid + "{}", nil, bad},
		{"wrong version", peer, strings.Replace(valid, `"version":1`, `"version":2`, 1), nil, bad},
		{"numeric pair", peer, strings.Replace(valid, `"7"`, "7", 1), nil, bad},
		{"aliased decimal", peer, strings.Replace(valid, `"11"`, `"011"`, 1), nil, bad},
		{"duplicate escaped pair key", peer, strings.Replace(valid, `"specRevision":"11"`, `"specRevision":"11","specRevi\u0073ion":"11"`, 1), nil, bad},
		{"controller override", peer, packet("close-gate", `,"controllerId":"other"`), nil, bad},
		{"scope override", peer, packet("close-gate", `,"scope":{"targetId":"other"}`), nil, bad},
		{"open boolean override", peer, packet("read-open", `,"open":true`), nil, bad},
		{"unexposed action", peer, packet("switch-pool", ""), nil, bad},
		{"unexposed pool", peer, packet("withdraw", testWithdrawFields+`,"backends":[]`), nil, bad},
		{"retirement after desired revision", peer, packet("withdraw", strings.Replace(testWithdrawFields, `"9"`, `"12"`, 1)), nil, bad},
		{"numeric withdrawal edge version", peer, packet("withdraw", strings.Replace(testWithdrawFields, `"3"`, "3", 1)), nil, bad},
		{"withdrawal missing episode", peer, packet("withdraw", `,"expectedEdgeVersion":"3","commandId":"withdraw-1"`), nil, bad},
		{"withdrawal invalid command id", peer, packet("withdraw", strings.Replace(testWithdrawFields, "withdraw-1", "bad/id", 1)), nil, bad},
		{"short observation time", peer, packet("attest-closed", `,"observedAt":"2026-12-05T07:08:09.030Z"`), nil, bad},
		{"submillisecond observation", peer, packet("attest-closed", `,"observedAt":"2026-12-05T07:08:09.030000001Z"`), nil, bad},
		{"empty proof set", peer, packet("open-gate", `,"observedAt":`+testObservation+`,"proofs":[]`), nil, bad},
		{"null proof set", peer, packet("open-gate", `,"observedAt":`+testObservation+`,"proofs":null`), nil, bad},
		{"duplicate proof target", peer, packet("open-gate", `,"observedAt":`+testObservation+`,"proofs":[`+testProofJSON+`,`+testProofJSON+`]`), nil, bad},
		{"duplicate nested proof key", peer, packet("open-gate", strings.Replace(testOpenFields, `"kind":"routes"`, `"kind":"routes","kind":"routes"`, 1)), nil, bad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(handler, tc.tls, tc.body, tc.mutate)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "secret") || owner.action != "" {
				t.Fatalf("got %d %s, want %d without dispatch (got %q)", w.Code, w.Body, tc.status, owner.action)
			}
		})
	}
}

func TestControlRequiresMutualTLS(t *testing.T) {
	authority := newCertificate(t, nil)
	client := newCertificate(t, authority, testPeer)
	wrongURI := newCertificate(t, authority, "spiffe://iori.test/controllers/other")
	untrusted := newCertificate(t, newCertificate(t, nil), testPeer)
	server := httptest.NewUnstartedServer(testHandler(t, &ownerStub{}, 0))
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(authority.Leaf)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
		want int
	}{
		{"trusted peer with bound URI", client, http.StatusOK},
		{"trusted peer with other URI", wrongURI, http.StatusForbidden},
		{"untrusted issuer with bound URI", untrusted, 0},
		{"missing peer certificate", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverRoots}
			if tc.cert != nil {
				config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return tc.cert, nil
				}
			}
			transport := &http.Transport{TLSClientConfig: config}
			defer transport.CloseIdleConnections()
			httpClient := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			response, err := httpClient.Post(server.URL+Path, "application/json", strings.NewReader(packet("close-gate", "")))
			if err != nil {
				if tc.want != 0 {
					t.Fatal(err)
				}
				return
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("got %d, want %d", response.StatusCode, tc.want)
			}
		})
	}
}

func TestControlBoundsCompleteProofInventory(t *testing.T) {
	owner := &ownerStub{}
	handler := testHandler(t, owner, 0)
	peer := testTLS(t, testPeer)
	items := make([]string, store.MaxFenceTargets+1)
	for i := range items {
		items[i] = strings.Replace(testProofJSON, "route-target", fmt.Sprintf("route-target-%d", i), 1)
	}
	open := func(proofs []string) *httptest.ResponseRecorder {
		return post(handler, peer, packet("open-gate", `,"observedAt":`+testObservation+`,"proofs":[`+strings.Join(proofs, ",")+`]`), nil)
	}
	if w := open(items); w.Code != http.StatusBadRequest || owner.action != "" {
		t.Fatalf("oversized inventory: %d %s", w.Code, w.Body)
	}
	if w := open(items[:store.MaxFenceTargets]); w.Code != http.StatusOK || len(owner.barrier.Proofs) != store.MaxFenceTargets {
		t.Fatalf("maximum inventory: %d %s", w.Code, w.Body)
	}
}

func TestControlRejectsMismatchedOwnerResults(t *testing.T) {
	peer := testTLS(t, testPeer)
	for _, tc := range []struct {
		name   string
		action string
		fields string
		stub   ownerStub
		status int
	}{
		{"other fence", "close-gate", "", ownerStub{otherFence: true}, http.StatusServiceUnavailable},
		{"closed gate", "read-open", "", ownerStub{forceClosed: true}, http.StatusServiceUnavailable},
		{"other measurement fence", "measure-closed", "", ownerStub{otherFence: true}, http.StatusServiceUnavailable},
		{"other proof target", "attest-closed", `,"observedAt":` + testObservation, ownerStub{otherProof: true}, http.StatusServiceUnavailable},
		{"wrong withdrawal version", "withdraw", testWithdrawFields, ownerStub{otherEdgeVersion: true}, http.StatusServiceUnavailable},
		{"wrong publish version", "publish-pool", testPublishPoolFields, ownerStub{otherEdgeVersion: true}, http.StatusServiceUnavailable},
		{"wrong restore version", "restore-pool", testRestorePoolFields, ownerStub{otherEdgeVersion: true}, http.StatusServiceUnavailable},
		{"stale restore episode", "restore-pool", testRestorePoolFields, ownerStub{err: routeledger.ErrStale}, http.StatusConflict},
		{"stale", "close-gate", "", ownerStub{err: fmt.Errorf("private details: %w", routeledger.ErrStale)}, http.StatusConflict},
		{"unknown error", "close-gate", "", ownerStub{err: errors.New("private details")}, http.StatusServiceUnavailable},
		{"deadline", "close-gate", "", ownerStub{waitDeadline: true}, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var timeout time.Duration
			if tc.stub.waitDeadline {
				timeout = 20 * time.Millisecond
			}
			w := post(testHandler(t, &tc.stub, timeout), peer, packet(tc.action, tc.fields), nil)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private details") || tc.stub.action != tc.action {
				t.Fatalf("got %d %s, want %d, dispatched %q", w.Code, w.Body, tc.status, tc.stub.action)
			}
		})
	}
}

type ownerStub struct {
	action           string
	fence            routeledger.Fence
	observedAt       time.Time
	barrier          routeledger.BarrierSubmission
	pool             routeledger.VerifiedPoolCommand
	removedAt        int64
	expectedVersion  int64
	commandID        string
	otherFence       bool
	openOnClose      bool
	forceClosed      bool
	otherProof       bool
	otherEdgeVersion bool
	waitDeadline     bool
	err              error
}

func (s *ownerStub) gate(ctx context.Context, action string, fence routeledger.Fence, open bool) (routeledger.FenceState, error) {
	s.action, s.fence = action, fence
	if s.waitDeadline {
		<-ctx.Done()
	}
	if s.otherFence {
		fence.Revision++
	}
	return routeledger.FenceState{Fence: fence, Open: open && !s.forceClosed, EdgeVersion: 3}, s.err
}

func (s *ownerStub) Close(ctx context.Context, fence routeledger.Fence) (routeledger.FenceState, error) {
	return s.gate(ctx, "close-gate", fence, s.openOnClose)
}

func (s *ownerStub) ReadOpen(ctx context.Context, fence routeledger.Fence) (routeledger.FenceState, error) {
	return s.gate(ctx, "read-open", fence, true)
}

func (s *ownerStub) Open(ctx context.Context, fence routeledger.Fence, barrier routeledger.BarrierSubmission) (routeledger.FenceState, error) {
	s.barrier = barrier
	return s.gate(ctx, "open-gate", fence, true)
}

func (s *ownerStub) MeasureClosed(ctx context.Context, fence routeledger.Fence) (routeledger.ClosedFence, error) {
	gate, err := s.gate(ctx, "measure-closed", fence, false)
	return routeledger.ClosedFence{Fence: gate.Fence, ClosedAt: testTime, EvidenceRef: testEvidence}, err
}

func (s *ownerStub) AttestClosed(_ context.Context, fence routeledger.Fence, observedAt time.Time) (fenceproof.Proof, error) {
	s.action, s.fence, s.observedAt = "attest-closed", fence, observedAt
	proof := testProof
	if s.otherProof {
		proof.Target.TargetID = "other"
	}
	return proof, s.err
}

func (s *ownerStub) Withdraw(_ context.Context, fence routeledger.Fence, removedAt, expectedVersion int64, commandID string) (int64, error) {
	s.action, s.fence = "withdraw", fence
	s.removedAt, s.expectedVersion, s.commandID = removedAt, expectedVersion, commandID
	if s.otherEdgeVersion {
		return expectedVersion, s.err
	}
	return expectedVersion + 1, s.err
}

func (s *ownerStub) ChangeVerifiedPool(_ context.Context, fence routeledger.Fence, command routeledger.VerifiedPoolCommand) (int64, error) {
	s.action, s.fence, s.pool = "publish-pool", fence, command
	if command.RemovedAtRevision != 0 {
		s.action = "restore-pool"
	}
	if s.otherEdgeVersion {
		return command.ExpectedEdgeVersion, s.err
	}
	return command.ExpectedEdgeVersion + 1, s.err
}

func testHandler(t *testing.T, owner Owner, timeout time.Duration) http.Handler {
	t.Helper()
	handler, err := New(Config{Scope: testScope, ControllerID: testFence.ControllerID, PeerURI: testPeer, Timeout: timeout}, owner)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func testTLS(t *testing.T, uris ...string) *tls.ConnectionState {
	t.Helper()
	authority := newCertificate(t, nil)
	leaf := newCertificate(t, authority, uris...).Leaf
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf, authority.Leaf}}}
}

func newCertificate(t *testing.T, authority *tls.Certificate, uris ...string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true}
	issuer, signingKey := template, key
	if authority == nil {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		issuer, signingKey = authority.Leaf, authority.PrivateKey.(*ecdsa.PrivateKey)
		template.SerialNumber = big.NewInt(2)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	for _, raw := range uris {
		uri, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func post(handler http.Handler, peer *tls.ConnectionState, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	r.TLS = peer
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func packet(action, fields string) string {
	return `{"version":1,"action":"` + action + `","pair":` + testPairJSON + fields + `}`
}

func equalJSON(actual, expected string) bool {
	var a, b any
	return json.Unmarshal([]byte(actual), &a) == nil && json.Unmarshal([]byte(expected), &b) == nil && reflect.DeepEqual(a, b)
}

func TestScopedControlRejectsCrossedRouteDespiteMutualTLS(t *testing.T) {
	authority := newCertificate(t, nil)
	client := newCertificate(t, authority, testPeer)
	f := &countedCloseOwner{}
	server := httptest.NewUnstartedServer(testHandler(t, f, 0))
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(authority.Leaf)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: serverRoots,
		Certificates: []tls.Certificate{*client}}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 2 * time.Second}

	scope := ownercontrol.Scope{InstallationID: testScope.InstallationID, ControllerID: testFence.ControllerID,
		Address: fenceproof.Address(testScope.Address), Target: store.FenceTarget{Kind: "routes", TargetID: testScope.TargetID}}
	crossed := scope
	crossed.Address.EnvironmentID = "ien-00000000000000002"
	if crossed == scope {
		t.Fatal("test must cross distinct environments")
	}
	operation := json.RawMessage(packet("close-gate", ""))
	post := func(path string, body []byte, want int) []byte {
		resp, err := httpClient.Post(server.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("status = %d, error = %v, expected %d: %s", resp.StatusCode, err, want, raw)
		}
		return raw
	}
	wrapped, err := ownercontrol.Wrap(crossed, operation)
	if err != nil {
		t.Fatal(err)
	}
	post(ownercontrol.Path, wrapped, http.StatusForbidden)
	if f.closes.Load() != 0 {
		t.Fatal("authenticated crossed route request reached the owner")
	}
	wrapped, err = ownercontrol.Wrap(scope, operation)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := ownercontrol.Unwrap(post(ownercontrol.Path, wrapped, http.StatusOK), scope)
	if err != nil || !bytes.Equal(reply, post(Path, operation, http.StatusOK)) || f.closes.Load() != 2 {
		t.Fatalf("scoped or legacy route dispatch failed: %v, owner closes %d", err, f.closes.Load())
	}
}

type countedCloseOwner struct {
	ownerStub
	closes atomic.Int32
}

func (o *countedCloseOwner) Close(ctx context.Context, fence routeledger.Fence) (routeledger.FenceState, error) {
	o.closes.Add(1)
	return o.ownerStub.Close(ctx, fence)
}

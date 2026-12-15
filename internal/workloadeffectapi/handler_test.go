// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadeffectapi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadeffectapi"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	controllerURI = "spiffe://d6.test/controller/assigned"
	digest        = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pairJSON      = `{"assignmentGeneration":"2","specRevision":"7","protectedTargetsDigest":"` + digest + `"}`
	timeJSON      = `"2026-12-05T08:15:01.123000000Z"`
	proofJSON     = `{"target":{"kind":"workloads","targetId":"slot"},"mechanism":"fenced_at_owner","evidenceRef":"fence-123","attestation":"a.b.c"}`
)

var (
	pair = workloadfence.Pair{Generation: 2, Revision: 7, TargetsDigest: digest}
	key  = workloadfence.Key{InstallationID: "install", OwnerID: "owner", TargetID: "slot", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "application", EnvironmentID: "environment",
	}}
	observationTime = time.Date(2026, 12, 5, 8, 15, 1, 123000000, time.UTC)
	proof           = fenceproof.Proof{Target: store.FenceTarget{Kind: "workloads", TargetID: "slot"},
		Mechanism: "fenced_at_owner", EvidenceRef: "fence-123", Attestation: "a.b.c"}
)

func TestControlActionsAndResponseScope(t *testing.T) {
	cert := verifiedPeer(t, controllerURI)
	tests := []struct {
		action, fields, responseField string
		trace                         string
	}{
		{"current", `,"pair":` + pairJSON, "progress", "authorize current"},
		{"prepare", `,"pair":` + pairJSON + `,"expectedSequence":"0"`, "progress", "prepare"},
		{"advance", `,"pair":` + pairJSON, "progress", "advance"},
		{"measure", `,"pair":` + pairJSON, "measurement", "authorize measure"},
		{"attest", `,"pair":` + pairJSON + `,"observedAt":` + timeJSON, "proof", "attest"},
		{"open", `,"expectedSequence":"3","observedAt":` + timeJSON + `,"targets":[{"kind":"workloads","targetId":"slot"}],"proofs":[` + proofJSON + `]`, "progress", "open"},
		{"preview", `,"pair":` + pairJSON, "changeDigest", "preview"},
		{"execute", `,"pair":` + pairJSON + `,"commandId":"exact-1","changeDigest":"` + digest + `"`, "command", "execute"},
		{"preview-retirement", `,"pair":` + pairJSON, "changeDigest", "preview-retirement"},
		{"retire", `,"pair":` + pairJSON + `,"commandId":"exact-1","changeDigest":"` + digest + `"`, "command", "retire"},
		{"preview-deactivation", `,"pair":` + pairJSON, "changeDigest", "preview-deactivation"},
		{"deactivate", `,"pair":` + pairJSON + `,"commandId":"exact-1","changeDigest":"` + digest + `"`, "command", "deactivate"},
		{"measure-retirement", `,"pair":` + pairJSON, "retirement", "measure-retirement"},
	}
	for _, tt := range tests {
		t.Run(tt.action, func(t *testing.T) {
			fixture := &fakeOwner{t: t}
			handler := testHandler(t, fixture)
			response := post(handler, cert, packet(tt.action, tt.fields), nil)
			if response.Code != http.StatusOK || strings.Join(fixture.calls, " ") != tt.trace {
				t.Fatalf("status %d, calls %v, body %s", response.Code, fixture.calls, response.Body)
			}
			var reply map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || len(reply) != 3 ||
				string(reply["version"]) != "1" || string(reply["action"]) != `"`+tt.action+`"` || len(reply[tt.responseField]) == 0 ||
				strings.Contains(response.Body.String(), "private-marker") {
				t.Fatalf("wrong response fields: %s", response.Body)
			}
			switch tt.action {
			case "preview":
				_, want, err := workloadfence.NormalizeChange(fixture.rendered())
				if err != nil || string(reply["changeDigest"]) != `"`+want+`"` {
					t.Fatalf("wrong canonical render digest: %s (%v)", response.Body, err)
				}
			case "preview-retirement":
				_, want, err := workloadfence.NormalizeChange(workloadfence.WorkloadChange{Retire: true})
				if err != nil || string(reply["changeDigest"]) != `"`+want+`"` {
					t.Fatalf("wrong retirement digest: %s (%v)", response.Body, err)
				}
			case "preview-deactivation":
				_, want, err := workloadfence.NormalizeChange(workloadfence.WorkloadChange{Deactivate: true})
				if err != nil || string(reply["changeDigest"]) != `"`+want+`"` {
					t.Fatalf("wrong deactivation digest: %s (%v)", response.Body, err)
				}
			case "execute", "retire", "deactivate":
				if got := string(reply["command"]); got != `{"commandId":"exact-1","changeDigest":"`+digest+`","state":"committed"}` {
					t.Fatalf("wrong command metadata: %s", got)
				}
			case "measure":
				for _, field := range []string{"installedAt", "measuredAt", "readAt"} {
					if !strings.Contains(string(reply["measurement"]), `"`+field+`":`+timeJSON) {
						t.Fatalf("measurement omits %s: %s", field, response.Body)
					}
				}
			case "measure-retirement":
				want := `{"commandId":"exact-1","retiredAt":` + pairJSON + `,"deploymentResourceVersion":"987","measuredAt":` + timeJSON + `,"readAt":` + timeJSON + `}`
				if got := string(reply["retirement"]); got != want {
					t.Fatalf("wrong retirement evidence: %s", got)
				}
			}
		})
	}
}

func TestControlRejectsUnboundPeersAndInvalidWire(t *testing.T) {
	allowed := verifiedPeer(t, controllerURI)
	wrong := verifiedPeer(t, "spiffe://d6.test/controller/other")
	multi := verifiedPeer(t, controllerURI, "spiffe://d6.test/controller/other")
	unverified := *allowed
	unverified.VerifiedChains = nil
	mismatched := *allowed
	mismatched.VerifiedChains = wrong.VerifiedChains
	expired := *allowed
	leaf := *allowed.PeerCertificates[0]
	leaf.NotAfter = time.Now().Add(-time.Minute)
	expired.PeerCertificates = []*x509.Certificate{&leaf}
	expired.VerifiedChains = [][]*x509.Certificate{{&leaf}}
	valid := packet("prepare", `,"pair":`+pairJSON+`,"expectedSequence":"0"`)
	tests := []struct {
		name, body string
		peer       *tls.ConnectionState
		mutate     func(*http.Request)
		status     int
	}{
		{"no tls", valid, nil, nil, 403},
		{"wrong role", valid, wrong, nil, 403},
		{"multiple URI SANs", valid, multi, nil, 403},
		{"unverified chain", valid, &unverified, nil, 403},
		{"verified unrelated leaf", valid, &mismatched, nil, 403},
		{"expired chain", valid, &expired, nil, 403},
		{"unknown action", packet("apply", ""), allowed, nil, 400},
		{"unknown version", strings.Replace(valid, `"version":1`, `"version":2`, 1), allowed, nil, 400},
		{"unexpected property", valid[:len(valid)-1] + `,"template":{}}`, allowed, nil, 400},
		{"case alias", strings.Replace(valid, `"pair"`, `"PAIR"`, 1), allowed, nil, 400},
		{"duplicate field", valid[:len(valid)-1] + `,"expectedSequence":"0"}`, allowed, nil, 400},
		{"duplicate nested field", strings.Replace(valid, `"specRevision":"7"`, `"specRevision":"7","specRevision":"7"`, 1), allowed, nil, 400},
		{"null nested field", strings.Replace(valid, `"specRevision":"7"`, `"specRevision":null`, 1), allowed, nil, 400},
		{"missing nested field", strings.Replace(valid, `,"specRevision":"7"`, "", 1), allowed, nil, 400},
		{"numeric sequence", strings.Replace(valid, `"expectedSequence":"0"`, `"expectedSequence":0`, 1), allowed, nil, 400},
		{"leading zero", strings.Replace(valid, `"expectedSequence":"0"`, `"expectedSequence":"00"`, 1), allowed, nil, 400},
		{"wrong action field", packet("measure", `,"pair":`+pairJSON+`,"expectedSequence":"4"`), allowed, nil, 400},
		{"retire without digest", packet("retire", `,"pair":`+pairJSON+`,"commandId":"exact-1"`), allowed, nil, 400},
		{"deactivation without digest", packet("deactivate", `,"pair":`+pairJSON+`,"commandId":"exact-1"`), allowed, nil, 400},
		{"arbitrary replicas on deactivation", packet("deactivate", `,"pair":`+pairJSON+`,"commandId":"exact-1","changeDigest":"`+digest+`","replicas":5`), allowed, nil, 400},
		{"arbitrary template on deactivation", packet("preview-deactivation", `,"pair":`+pairJSON+`,"template":{}`), allowed, nil, 400},
		{"deactivation at bootstrap revision", packet("preview-deactivation", `,"pair":`+strings.Replace(pairJSON, `"specRevision":"7"`, `"specRevision":"0"`, 1)), allowed, nil, 400},
		{"retirement at bootstrap revision", packet("preview-retirement", `,"pair":`+strings.Replace(pairJSON, `"specRevision":"7"`, `"specRevision":"0"`, 1)), allowed, nil, 400},
		{"untrusted retirement command ID", packet("measure-retirement", `,"pair":`+pairJSON+`,"commandId":"exact-1"`), allowed, nil, 400},
		{"missing barrier", packet("open", `,"expectedSequence":"3","observedAt":`+timeJSON), allowed, nil, 400},
		{"null proof entry", packet("open", `,"expectedSequence":"3","observedAt":`+timeJSON+`,"targets":[{"kind":"workloads","targetId":"slot"}],"proofs":[null]`), allowed, nil, 400},
		{"unknown proof property", packet("open", `,"expectedSequence":"3","observedAt":`+timeJSON+`,"targets":[{"kind":"workloads","targetId":"slot"}],"proofs":[`+proofJSON[:len(proofJSON)-1]+`,"ownerIdentity":"other"}]`), allowed, nil, 400},
		{"trailing data", valid + " {}", allowed, nil, 400},
		{"malformed UTF-8", valid + "\xff", allowed, nil, 400},
		{"query", valid, allowed, func(r *http.Request) { r.URL.RawQuery = "namespace=escape" }, 400},
		{"raw authorization", valid, allowed, func(r *http.Request) { r.Header.Set("Authorization", "Bearer injected") }, 400},
		{"content encoding", valid, allowed, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 400},
		{"content type", valid, allowed, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"oversize without content length", strings.Repeat(" ", 4<<20) + valid, allowed, func(r *http.Request) { r.ContentLength = -1 }, 413},
		{"wrong path", valid, allowed, func(r *http.Request) { r.URL.Path = "/v1/control/" }, 404},
		{"encoded path alias", valid, allowed, func(r *http.Request) { r.URL.RawPath = "/v1/contro%6c" }, 404},
		{"wrong method", valid, allowed, func(r *http.Request) { r.Method = http.MethodGet }, 405},
		{"canceled", valid, allowed, func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}, 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := &fakeOwner{t: t}
			response := post(testHandler(t, fixture), tt.peer, tt.body, tt.mutate)
			if response.Code != tt.status || len(fixture.calls) != 0 || strings.Contains(response.Body.String(), "injected") {
				t.Fatalf("status %d, want %d, calls %v, body %s", response.Code, tt.status, fixture.calls, response.Body)
			}
		})
	}
}

func TestControlAuthenticatesTLSClientRole(t *testing.T) {
	allowed := peerCertificate(t, controllerURI)
	wrong := peerCertificate(t, "spiffe://d6.test/controller/other")
	roots := x509.NewCertPool()
	roots.AddCert(allowed.Leaf)
	roots.AddCert(wrong.Leaf)
	f := &fakeOwner{t: t}
	server := httptest.NewUnstartedServer(testHandler(t, f))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)

	tests := []struct {
		name   string
		cert   *tls.Certificate
		status int
	}{
		{name: "verified exact role", cert: &allowed, status: http.StatusOK},
		{name: "verified wrong role", cert: &wrong, status: http.StatusForbidden},
		{name: "missing verified certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := server.Client().Transport.(*http.Transport).Clone()
			t.Cleanup(transport.CloseIdleConnections)
			if tt.cert != nil {
				transport.TLSClientConfig.Certificates = []tls.Certificate{*tt.cert}
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Post(server.URL+workloadeffectapi.Path, "application/json",
				strings.NewReader(packet("current", `,"pair":`+pairJSON)))
			if tt.status == 0 {
				if err == nil {
					response.Body.Close()
					t.Fatal("TLS handshake admitted a client without a certificate")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tt.status {
				t.Fatalf("status %d, want %d", response.StatusCode, tt.status)
			}
		})
	}
	server.Close()
	if strings.Join(f.calls, " ") != "authorize current" {
		t.Fatalf("incorrect backend calls: %v", f.calls)
	}
}

func TestControlAuthorizationTimeoutAndReplay(t *testing.T) {
	peer := verifiedPeer(t, controllerURI)
	prepare := packet("prepare", `,"pair":`+pairJSON+`,"expectedSequence":"0"`)
	measure := packet("measure", `,"pair":`+pairJSON)
	execute := packet("execute", `,"pair":`+pairJSON+`,"commandId":"exact-1","changeDigest":"`+digest+`"`)

	t.Run("measure consults actual assignment", func(t *testing.T) {
		f := &fakeOwner{t: t, authError: workloadfence.ErrDenied}
		response := post(testHandler(t, f), peer, measure, nil)
		if response.Code != 403 || strings.Join(f.calls, " ") != "authorize" {
			t.Fatalf("status %d, calls %v", response.Code, f.calls)
		}
	})
	t.Run("expired calls hide incomplete results", func(t *testing.T) {
		f := &fakeOwner{t: t, stall: true}
		cfg := config()
		cfg.Timeout = time.Millisecond
		handler, err := workloadeffectapi.New(cfg, f, f)
		if err != nil {
			t.Fatal(err)
		}
		response := post(handler, peer, prepare, nil)
		if response.Code != 503 || strings.Contains(response.Body.String(), "progress") || strings.Join(f.calls, " ") != "prepare" {
			t.Fatalf("status %d, calls %v, body %s", response.Code, f.calls, response.Body)
		}
	})
	t.Run("dependency text stays private", func(t *testing.T) {
		f := &fakeOwner{t: t, authError: errors.New("private-marker")}
		response := post(testHandler(t, f), peer, measure, nil)
		if response.Code != 503 || strings.Contains(response.Body.String(), "private-marker") {
			t.Fatalf("status %d, body %s", response.Code, response.Body)
		}
	})
	t.Run("exact replay delegates to the durable owner", func(t *testing.T) {
		f := &fakeOwner{t: t}
		handler := testHandler(t, f)
		first, repeated := post(handler, peer, execute, nil), post(handler, peer, execute, nil)
		conflict := post(handler, peer, strings.Replace(execute, `"changeDigest":"`+digest, `"changeDigest":"sha256:`+strings.Repeat("f", 64), 1), nil)
		if first.Code != 200 || repeated.Code != 200 || first.Body.String() != repeated.Body.String() || conflict.Code != 409 ||
			strings.Join(f.calls, " ") != "execute execute execute" {
			t.Fatalf("status %d/%d/%d, calls %v", first.Code, repeated.Code, conflict.Code, f.calls)
		}
	})
}

func TestControlReadSlotRequiresExactProtectedPeerAndComponent(t *testing.T) {
	f := &fakeOwner{t: t}
	handler := testHandler(t, f)
	fields := `,"pair":` + pairJSON + `,"componentId":"bound-component"`
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: config().ControllerID,
		Address: fenceproof.Address(key.Address), Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}
	raw, err := ownercontrol.Wrap(scope, json.RawMessage(packet("read-slot", fields)))
	if err != nil {
		t.Fatal(err)
	}
	scoped := func(r *http.Request) { r.URL.Path = ownercontrol.Path }
	cert := verifiedPeer(t, controllerURI)
	if got := post(handler, cert, packet("read-slot", fields), nil); got.Code != http.StatusBadRequest {
		t.Fatalf("unscoped read status = %d", got.Code)
	}
	wrong := verifiedPeer(t, "spiffe://d6.test/controller/foreign")
	if got := post(handler, wrong, string(raw), scoped); got.Code != http.StatusForbidden || len(f.calls) != 0 {
		t.Fatalf("foreign peer status = %d, calls %v", got.Code, f.calls)
	}
	response := post(handler, cert, string(raw), scoped)
	payload, err := ownercontrol.Unwrap(response.Body.Bytes(), scope)
	if response.Code != http.StatusOK || err != nil || strings.Join(f.calls, " ") != "read-slot" ||
		!strings.Contains(string(payload), `"uid":"native-deployment"`) {
		t.Fatalf("read-slot status = %d, body %s, calls %v, error %v", response.Code, payload, f.calls, err)
	}
}

func packet(action, fields string) string {
	return `{"version":1,"action":"` + action + `"` + fields + `}`
}

func post(handler http.Handler, tlsState *tls.ConnectionState, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, workloadeffectapi.Path, strings.NewReader(body))
	request.TLS = tlsState
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	if mutate != nil {
		mutate(request)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func config() workloadeffectapi.Config {
	return workloadeffectapi.Config{ControllerID: "bound-controller", PeerURI: controllerURI, ComponentID: "bound-component"}
}

func testHandler(t *testing.T, f *fakeOwner) http.Handler {
	t.Helper()
	handler, err := workloadeffectapi.New(config(), f, f)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func verifiedPeer(t *testing.T, uriStrings ...string) *tls.ConnectionState {
	t.Helper()
	cert := peerCertificate(t, uriStrings...).Leaf
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains: [][]*x509.Certificate{{cert}}}
}

func peerCertificate(t *testing.T, uriStrings ...string) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, raw := range uriStrings {
		value, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, value)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: cert}
}

type fakeOwner struct {
	t         *testing.T
	calls     []string
	authError error
	stall     bool
}

func (f *fakeOwner) Key() workloadfence.Key { return key }

func (f *fakeOwner) ReadSlotIdentity(_ context.Context, requested workloadfence.Pair, controller string) (workloadfence.Object, error) {
	f.binding(requested, controller)
	f.calls = append(f.calls, "read-slot")
	return workloadfence.Object{ClusterID: "cluster", Namespace: key.Address.AccountID, NamespaceUID: "native-namespace",
		Name: "worker", UID: "native-deployment"}, nil
}

func (f *fakeOwner) Current(context.Context) (workloadfence.Progress, error) {
	f.calls = append(f.calls, "current")
	return workloadfence.Progress{Sequence: 3, Pair: pair, State: workloadfence.Installed}, nil
}

func (f *fakeOwner) Prepare(ctx context.Context, expected int64, requested workloadfence.Pair, controller string) (workloadfence.Snapshot, error) {
	f.calls = append(f.calls, "prepare")
	f.binding(requested, controller)
	if expected != 0 {
		f.t.Fatalf("wrong expected sequence: %d", expected)
	}
	if f.stall {
		<-ctx.Done()
	}
	return f.snapshot(), nil
}

func (f *fakeOwner) AdvanceGate(_ context.Context, controller string, requested workloadfence.Pair) (workloadfence.Snapshot, error) {
	f.calls = append(f.calls, "advance")
	f.binding(requested, controller)
	return f.snapshot(), nil
}

func (f *fakeOwner) Observe(_ context.Context, requested workloadfence.Pair) (workloadfence.Observation, error) {
	f.calls = append(f.calls, "measure")
	if requested != pair {
		f.t.Fatalf("wrong measure pair: %+v", requested)
	}
	return workloadfence.Observation{State: workloadfence.Installed, InventoryDigest: digest, SnapshotID: "fence-snapshot",
		InstalledAt: observationTime, MeasuredAt: observationTime, ReadAt: observationTime}, nil
}

func (f *fakeOwner) ObserveRetirement(_ context.Context, request workloadfence.WorkRequest) (workloadfence.RetirementObservation, error) {
	f.calls = append(f.calls, "measure-retirement")
	f.binding(request.Pair, request.ControllerIdentity)
	if !request.Retire || request.ID != "" || request.ChangeDigest != "" || request.ComponentID != "bound-component" {
		f.t.Fatalf("wrong measure retirement scope: %+v", request)
	}
	return workloadfence.RetirementObservation{CommandID: "exact-1", RetiredAt: pair, ResourceVersion: "987",
		MeasuredAt: observationTime, ReadAt: observationTime}, nil
}

func (f *fakeOwner) AttestInstalled(_ context.Context, requested workloadfence.Pair, controller string, observedAt time.Time) (fenceproof.Proof, error) {
	f.calls = append(f.calls, "attest")
	f.binding(requested, controller)
	if !observedAt.Equal(observationTime) {
		f.t.Fatalf("wrong attestation timestamp: %s", observedAt)
	}
	return proof, nil
}

func (f *fakeOwner) BeginOpen(_ context.Context, expected int64, controller string, barrier workloadfence.BarrierSubmission) (workloadfence.Snapshot, error) {
	f.calls = append(f.calls, "open")
	f.binding(pair, controller)
	if expected != 3 || !barrier.ObservedAt.Equal(observationTime) || len(barrier.Targets) != 1 || barrier.Targets[0] != proof.Target ||
		len(barrier.Proofs) != 1 || barrier.Proofs[0] != proof {
		f.t.Fatalf("wrong barrier: expected %d, barrier %+v", expected, barrier)
	}
	return f.snapshot(), nil
}

func (f *fakeOwner) Execute(_ context.Context, command workloadfence.WorkRequest) (workloadfence.Command, error) {
	switch {
	case command.Retire:
		f.calls = append(f.calls, "retire")
	case command.Deactivate:
		f.calls = append(f.calls, "deactivate")
	default:
		f.calls = append(f.calls, "execute")
	}
	f.binding(command.Pair, command.ControllerIdentity)
	if command.ID != "exact-1" || command.ComponentID != "bound-component" {
		f.t.Fatalf("wrong command: %+v", command)
	}
	if command.ChangeDigest != digest {
		return workloadfence.Command{}, workloadfence.ErrConflict
	}
	return workloadfence.Command{ID: command.ID, ChangeDigest: command.ChangeDigest, State: workloadfence.Committed,
		Pair: command.Pair, ComponentID: command.ComponentID, ControllerIdentity: command.ControllerIdentity,
		Patch: workloadfence.Patch{Gate: "private-marker"}}, nil
}

func (f *fakeOwner) RecoverExisting(_ context.Context, request workloadfence.WorkRequest) (*workloadfence.Command, error) {
	f.calls = append(f.calls, "recover")
	f.binding(request.Pair, request.ControllerIdentity)
	if request.ComponentID != "bound-component" || request.ChangeDigest != digest || request.Retire || request.Deactivate || request.Retirement != nil {
		f.t.Fatalf("wrong recovery scope: %+v", request)
	}
	if request.ID == "no-match" {
		return nil, nil
	}
	if request.ID != "exact-1" {
		f.t.Fatalf("wrong recovery command: %+v", request)
	}
	return &workloadfence.Command{ID: request.ID, ChangeDigest: request.ChangeDigest, State: workloadfence.Committed,
		Pair: request.Pair, ComponentID: request.ComponentID, ControllerIdentity: request.ControllerIdentity,
		Patch: workloadfence.Patch{Gate: "private-marker"}}, nil
}

func (f *fakeOwner) AuthorizeGate(_ context.Context, action workloadfence.GateAction, scope workloadfence.Key, requested workloadfence.Pair, controller string) error {
	f.calls = append(f.calls, "authorize")
	f.binding(requested, controller)
	if scope != key || action != workloadfence.PrepareGate {
		f.t.Fatalf("wrong authority call: %s %+v", action, scope)
	}
	return f.authError
}

func (f *fakeOwner) LoadChange(_ context.Context, scope workloadfence.Key, request workloadfence.WorkRequest) (workloadfence.WorkloadChange, error) {
	f.binding(request.Pair, request.ControllerIdentity)
	if scope != key || request.ComponentID != "bound-component" || request.ID != "" || request.ChangeDigest != "" {
		f.t.Fatalf("wrong preview scope: %+v %+v", scope, request)
	}
	if request.Retire {
		f.calls = append(f.calls, "preview-retirement")
		return workloadfence.WorkloadChange{Retire: true}, nil
	}
	if request.Deactivate {
		f.calls = append(f.calls, "preview-deactivation")
		return workloadfence.WorkloadChange{Deactivate: true}, nil
	}
	f.calls = append(f.calls, "preview")
	return f.rendered(), nil
}

func (f *fakeOwner) binding(requested workloadfence.Pair, controller string) {
	f.t.Helper()
	if requested != pair || controller != "bound-controller" {
		f.t.Fatalf("wrong binding: %+v, %q", requested, controller)
	}
}

func (f *fakeOwner) snapshot() workloadfence.Snapshot {
	return workloadfence.Snapshot{Fence: &workloadfence.Fence{Sequence: 3, Pair: pair, State: workloadfence.Installed,
		Gate: "private-marker", Seal: &workloadfence.SealIntent{Patch: workloadfence.Patch{Gate: "private-marker"}}}}
}

func (f *fakeOwner) rendered() workloadfence.WorkloadChange {
	return workloadfence.WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"labels":{"marker":"private-marker"},"containers":[]}`)}
}

func TestScopedControlRejectsCrossedWorkloadBeforeReadOrMutation(t *testing.T) {
	f := &fakeOwner{t: t}
	handler := testHandler(t, f)
	peer := verifiedPeer(t, controllerURI)
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: config().ControllerID,
		Address: fenceproof.Address(key.Address), Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}
	crossed := scope
	crossed.Address.EnvironmentID = "ien-00000000000000002"
	scoped := func(scope ownercontrol.Scope, payload string) *httptest.ResponseRecorder {
		raw, err := ownercontrol.Wrap(scope, json.RawMessage(payload))
		if err != nil {
			t.Fatal(err)
		}
		return post(handler, peer, string(raw), func(r *http.Request) { r.URL.Path = ownercontrol.Path })
	}
	for _, payload := range []string{
		packet("current", `,"pair":`+pairJSON),
		packet("prepare", `,"pair":`+pairJSON+`,"expectedSequence":"0"`),
	} {
		if w := scoped(crossed, payload); w.Code != http.StatusForbidden || len(f.calls) != 0 {
			t.Fatalf("crossed scope: status %d, calls %v", w.Code, f.calls)
		}
	}
	payload := packet("prepare", `,"pair":`+pairJSON+`,"expectedSequence":"0"`)
	if w := post(handler, peer, payload, func(r *http.Request) { r.URL.Path = ownercontrol.Path }); w.Code != http.StatusBadRequest || len(f.calls) != 0 {
		t.Fatalf("unscoped payload at v2: status %d, calls %v", w.Code, f.calls)
	}
	current := scoped(scope, payload)
	inner, err := ownercontrol.Unwrap(current.Body.Bytes(), scope)
	legacy := post(handler, peer, payload, nil)
	if current.Code != http.StatusOK || legacy.Code != http.StatusOK || err != nil ||
		string(inner) != legacy.Body.String() || strings.Join(f.calls, " ") != "prepare prepare" {
		t.Fatalf("scoped or legacy request failed: %d %d %v %v", current.Code, legacy.Code, err, f.calls)
	}
}

func TestScopedOrdinaryControlBindsComponentAndPair(t *testing.T) {
	peer := verifiedPeer(t, controllerURI)
	scope := ownercontrol.Scope{InstallationID: key.InstallationID, ControllerID: config().ControllerID,
		Address: fenceproof.Address(key.Address), Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}

	fields := `,"pair":` + pairJSON + `,"componentId":"` + config().ComponentID + `"`
	executeFields := fields + `,"commandId":"exact-1","changeDigest":"` + digest + `"`
	tests := []struct {
		name, action, fields, wantCall, responseField string
		legacy                                        bool
		wantStatus                                    int
	}{
		{"exact preview", "preview", fields, "preview", "changeDigest", false, 200},
		{"exact execute", "execute", executeFields, "execute", "command", false, 200},
		{"exact recovery", "recover", executeFields, "recover", "recovery", false, 200},
		{"absent recovery", "recover", strings.Replace(executeFields, "exact-1", "no-match", 1), "recover", "recovery", false, 200},
		{"wrong preview component", "preview", strings.Replace(fields, config().ComponentID, "other-component", 1), "", "", false, 403},
		{"wrong execute component", "execute", strings.Replace(executeFields, config().ComponentID, "other-component", 1), "", "", false, 403},
		{"wrong recovery component", "recover", strings.Replace(executeFields, config().ComponentID, "other-component", 1), "", "", false, 403},
		{"missing recovery component", "recover", strings.Replace(executeFields, `,"componentId":"`+config().ComponentID+`"`, "", 1), "", "", false, 400},
		{"legacy recovery path", "recover", executeFields, "", "", true, 400},
		{"recovery with unassigned revision", "recover", strings.Replace(executeFields, `"specRevision":"7"`, `"specRevision":"0"`, 1), "", "", false, 400},
		{"component field on legacy path", "preview", fields, "", "", true, 400},
		{"component field on retirement", "preview-retirement", fields, "", "", false, 400},
		{"invalid component", "preview", strings.Replace(fields, config().ComponentID, "invalid.component", 1), "", "", false, 400},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			owner := &fakeOwner{t: t}
			handler := testHandler(t, owner)
			body := packet(test.action, test.fields)
			var response *httptest.ResponseRecorder
			if test.legacy {
				response = post(handler, peer, body, nil)
			} else {
				raw, err := ownercontrol.Wrap(scope, json.RawMessage(body))
				if err != nil {
					t.Fatal(err)
				}
				response = post(handler, peer, string(raw), func(r *http.Request) { r.URL.Path = ownercontrol.Path })
			}
			if response.Code != test.wantStatus || strings.Join(owner.calls, " ") != test.wantCall {
				t.Fatalf("status %d, calls %v, body %s", response.Code, owner.calls, response.Body)
			}
			if response.Code != http.StatusOK {
				return
			}
			inner, err := ownercontrol.Unwrap(response.Body.Bytes(), scope)
			var payload map[string]json.RawMessage
			if err != nil || json.Unmarshal(inner, &payload) != nil || len(payload) != 5 ||
				string(payload["componentId"]) != `"`+config().ComponentID+`"` || string(payload["pair"]) != pairJSON ||
				len(payload[test.responseField]) == 0 || strings.Contains(string(inner), "private-marker") {
				t.Fatalf("response = %s, unwrap error = %v", response.Body, err)
			}
			switch test.name {
			case "exact recovery":
				want := `{"found":true,"command":{"commandId":"exact-1","changeDigest":"` + digest + `","state":"committed"}}`
				if string(payload["recovery"]) != want {
					t.Fatalf("recovery = %s, want %s", payload["recovery"], want)
				}
			case "absent recovery":
				if got := string(payload["recovery"]); got != `{"found":false}` {
					t.Fatalf("absent recovery exposed command metadata: %s", got)
				}
			}
		})
	}
}

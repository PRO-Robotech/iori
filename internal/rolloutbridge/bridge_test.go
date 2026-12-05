// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	routePeer    = "spiffe://test/route/rollout"
	workloadPeer = "spiffe://test/workload/rollout"
	controller   = "spiffe://test/controller/control"
	observerPeer = "spiffe://test/workload/observer"
)

func TestHandlersRejectMissingOwners(t *testing.T) {
	scope, edit := testEdit()
	config := HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: workloadPeer}
	if _, err := NewPermitHandler(config, permitFunc(nil)); err != routeledger.ErrInvalid {
		t.Fatalf("nil permit owner error = %v", err)
	}
	config.PeerURI = routePeer
	if _, err := NewSettlementHandler(config, settlementFunc(nil)); err != routeledger.ErrInvalid {
		t.Fatalf("nil settlement owner error = %v", err)
	}
	config.PeerURI = observerPeer
	if _, err := NewAppliedHandler(config, appliedFunc(nil)); err != routeledger.ErrInvalid {
		t.Fatalf("nil applied owner error = %v", err)
	}
}

func TestBridgePinsPeerTLSVersionAndOperation(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	var permitCalls, settlementCalls atomic.Int32
	permit, err := NewPermitHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: workloadPeer}, permitFunc(
		func(_ context.Context, gotScope routeledger.Scope, fence routeledger.Fence, target, command, digest string) (routeledger.SlotEdit, error) {
			permitCalls.Add(1)
			if gotScope != scope || fence != edit.Fence || target != edit.Slot.TargetID ||
				command != edit.Change.CommandID || digest != edit.Change.ChangeDigest {
				t.Error("permit reader received a different key")
			}
			return edit, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	settlement, err := NewSettlementHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: routePeer}, settlementFunc(
		func(_ context.Context, gotScope routeledger.Scope, gotEdit routeledger.SlotEdit) (routeledger.SlotEditResult, error) {
			settlementCalls.Add(1)
			if gotScope != scope || gotEdit != edit {
				t.Error("settlement authority received a different key")
			}
			return routeledger.SlotDeactivated, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	// The listener offers TLS 1.2 as well, so both directions must enforce 1.3.
	routeServer := material.serve(t, material.route, permit, 0)
	workloadServer := material.serve(t, material.workload, settlement, 0)
	permitConfig := material.config(routeServer, routePeer, material.workload)
	permitClient, err := NewPermitClient(permitConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := permitClient.ReadReservedSlotEdit(t.Context(), scope, edit.Fence, edit.Slot.TargetID,
		edit.Change.CommandID, edit.Change.ChangeDigest); err != nil || got != edit {
		t.Fatalf("permit = %+v, error = %v", got, err)
	}
	settlementClient, err := NewSettlementClient(material.config(workloadServer, workloadPeer, material.route))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := settlementClient.ConfirmSlotSettlement(t.Context(), scope, edit); err != nil || got != routeledger.SlotDeactivated {
		t.Fatalf("settlement = %q, error = %v", got, err)
	}
	wrongScope := scope
	wrongScope.Address.ProjectID = "other-project"
	if got, err := settlementClient.ConfirmSlotSettlement(t.Context(), wrongScope, edit); got != "" || err != routeledger.ErrUnavailable {
		t.Fatalf("wrong scope settlement = %q, error = %v", got, err)
	}
	wrongEdit := edit
	wrongEdit.Slot.TargetID, wrongEdit.Change.TargetID = "other-target", "other-target"
	if got, err := settlementClient.ConfirmSlotSettlement(t.Context(), scope, wrongEdit); got != "" || err != routeledger.ErrUnavailable {
		t.Fatalf("wrong target settlement = %q, error = %v", got, err)
	}
	if got, err := permitClient.ReadReservedSlotEdit(t.Context(), scope, edit.Fence, "other-target",
		edit.Change.CommandID, edit.Change.ChangeDigest); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
		t.Fatalf("wrong target permit = %+v, error = %v", got, err)
	}
	wrongPath, err := NewSettlementClient(permitConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrongPath.ConfirmSlotSettlement(t.Context(), scope, edit); got != "" || err != routeledger.ErrUnavailable {
		t.Fatalf("wrong operation settlement = %q, error = %v", got, err)
	}

	legacyServer := material.serve(t, material.route, permit, tls.VersionTLS12)
	for _, test := range []struct {
		name   string
		config ownerhttp.Config
	}{
		{"wrong client peer", material.config(routeServer, routePeer, material.controller)},
		{"wrong server peer", material.config(routeServer, workloadPeer, material.workload)},
		{"TLS 1.2 server", material.config(legacyServer, routePeer, material.workload)},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewPermitClient(test.config)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadReservedSlotEdit(t.Context(), scope, edit.Fence, edit.Slot.TargetID,
				edit.Change.CommandID, edit.Change.ChangeDigest); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
				t.Fatalf("permit = %+v, error = %v", got, err)
			}
		})
	}
	status := material.postRaw(t, routeServer, PermitPath, tls.VersionTLS12, permitBody(t, scope, edit))
	if status != http.StatusForbidden {
		t.Fatalf("TLS 1.2 client status = %d", status)
	}
	if permitCalls.Load() != 1 || settlementCalls.Load() != 1 {
		t.Fatalf("owner calls = permit %d, settlement %d", permitCalls.Load(), settlementCalls.Load())
	}
}

func TestHandlersRejectInexactWireAndOwnerPermit(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	var calls atomic.Int32
	permit, err := NewPermitHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: workloadPeer}, permitFunc(
		func(_ context.Context, _ routeledger.Scope, _ routeledger.Fence, _, _, _ string) (routeledger.SlotEdit, error) {
			calls.Add(1)
			bad := edit
			bad.Change.CommandID = "different-command"
			return bad, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	server := material.serve(t, material.route, permit, 0)
	valid := permitBody(t, scope, edit)
	for _, test := range []struct{ name, body string }{
		{"unknown nested field", strings.Replace(valid, `"address":{`, `"address":{"uri":"unexpected",`, 1)},
		{"duplicate nested field", strings.Replace(valid, `"address":{`, `"address":{"accountId":"account",`, 1)},
		{"aliased field", strings.Replace(valid, `"accountId"`, `"AccountId"`, 1)},
		{"missing field", strings.Replace(valid, `"accountId":"account",`, ``, 1)},
		{"null field", strings.Replace(valid, `"accountId":"account"`, `"accountId":null`, 1)},
		{"unquoted revision", strings.Replace(valid, `"specRevision":"9"`, `"specRevision":9`, 1)},
		{"noncanonical revision", strings.Replace(valid, `"specRevision":"9"`, `"specRevision":"09"`, 1)},
		{"trailing document", valid + `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := material.postRaw(t, server, PermitPath, tls.VersionTLS13, test.body); got != http.StatusBadRequest {
				t.Errorf("status = %d", got)
			}
		})
	}
	if got := material.postRaw(t, server, PermitPath, tls.VersionTLS13, strings.Repeat(" ", maxBodyBytes)+valid); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d", got)
	}
	if calls.Load() != 0 {
		t.Fatal("malformed request reached owner")
	}
	// A correct request still fails when the bound owner returns another command.
	if got := material.postRaw(t, server, PermitPath, tls.VersionTLS13, valid); got != http.StatusServiceUnavailable {
		t.Fatalf("different command status = %d", got)
	}
	if calls.Load() != 1 {
		t.Fatal("valid request did not reach owner exactly once")
	}
}

func TestClientsRejectInexactReplies(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	for _, test := range []struct {
		name  string
		alter func(*permitResponse)
	}{
		{"installation", func(r *permitResponse) { r.Scope.InstallationID = "another" }},
		{"route target", func(r *permitResponse) { r.Scope.TargetID = "another" }},
		{"route", func(r *permitResponse) { r.Scope.RouteID = "another" }},
		{"route version", func(r *permitResponse) { r.Scope.RouteVersion = "another" }},
		{"address", func(r *permitResponse) { r.Scope.Address.AccountID = "another" }},
		{"generation", func(r *permitResponse) { r.Edit.Fence.Generation-- }},
		{"revision", func(r *permitResponse) { r.Edit.Fence.Revision++ }},
		{"protected targets digest", func(r *permitResponse) { r.Edit.Fence.TargetsDigest = testDigest("a") }},
		{"controller", func(r *permitResponse) { r.Edit.Fence.ControllerID = "another" }},
		{"workload target", func(r *permitResponse) { r.Edit.Slot.TargetID, r.Edit.Change.TargetID = "another", "another" }},
		{"command", func(r *permitResponse) { r.Edit.Change.CommandID = "another" }},
		{"change digest", func(r *permitResponse) { r.Edit.Change.ChangeDigest = testDigest("a") }},
	} {
		t.Run("permit/"+test.name, func(t *testing.T) {
			reply := permitResponse{Version: wireVersion, Scope: wireScope(scope), Edit: wireEdit(edit)}
			test.alter(&reply)
			server := material.serve(t, material.route, jsonReply(t, reply), 0)
			client, err := NewPermitClient(material.config(server, routePeer, material.workload))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadReservedSlotEdit(t.Context(), scope, edit.Fence, edit.Slot.TargetID,
				edit.Change.CommandID, edit.Change.ChangeDigest); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
				t.Fatalf("permit = %+v, error = %v", got, err)
			}
		})
	}
	for _, test := range []struct {
		name  string
		alter func(*settlementResponse)
	}{
		{"route version", func(r *settlementResponse) { r.Scope.RouteVersion = "another" }},
		{"deployment", func(r *settlementResponse) { r.Edit.Slot.DeploymentUID = "other-deployment" }},
		{"epoch", func(r *settlementResponse) { r.Edit.Epoch--; r.Edit.Change.PreviousEpoch-- }},
		{"unknown result", func(r *settlementResponse) { r.Result = "unknown" }},
	} {
		t.Run("settlement/"+test.name, func(t *testing.T) {
			reply := settlementResponse{Version: wireVersion, Scope: wireScope(scope), Edit: wireEdit(edit), Result: routeledger.SlotStopped}
			test.alter(&reply)
			server := material.serve(t, material.workload, jsonReply(t, reply), 0)
			client, err := NewSettlementClient(material.config(server, workloadPeer, material.route))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ConfirmSlotSettlement(t.Context(), scope, edit); got != "" || err != routeledger.ErrUnavailable {
				t.Fatalf("settlement = %q, error = %v", got, err)
			}
		})
	}
}

func TestAppliedBridgeBindsObserverScopeFenceAndTarget(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	var calls atomic.Int32
	handler, err := NewAppliedHandler(HandlerConfig{Scope: scope, TargetID: edit.Slot.TargetID, PeerURI: observerPeer}, appliedFunc(
		func(_ context.Context, fence routeledger.Fence, target string) (routeledger.SlotEdit, error) {
			calls.Add(1)
			if target != edit.Slot.TargetID {
				t.Error("the applied reader received another workload target")
			}
			if fence.Generation != edit.Fence.Generation {
				return routeledger.SlotEdit{}, routeledger.ErrStale
			}
			return edit, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	server := material.serve(t, material.route, handler, 0)
	client, err := NewAppliedClient(material.config(server, routePeer, material.observer))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadAppliedSlot(t.Context(), scope, edit.Fence, edit.Slot.TargetID); err != nil || got != edit {
		t.Fatalf("applied edit = %+v, error = %v", got, err)
	}

	raw, err := json.Marshal(appliedRequest{Version: wireVersion, Scope: wireScope(scope), Fence: wireFence(edit.Fence), TargetID: edit.Slot.TargetID})
	if err != nil {
		t.Fatal(err)
	}
	valid := string(raw)
	for _, test := range []struct {
		name   string
		peer   tls.Certificate
		body   string
		status int
	}{
		{"control peer", material.controller, valid, http.StatusForbidden},
		{"permit peer", material.workload, valid, http.StatusForbidden},
		{"route owner peer", material.route, valid, http.StatusForbidden},
		{"wrong route scope", material.observer, strings.Replace(valid, `"routeVersion":"v1"`, `"routeVersion":"v2"`, 1), http.StatusForbidden},
		{"wrong address", material.observer, strings.Replace(valid, `"projectId":"project"`, `"projectId":"other-project"`, 1), http.StatusForbidden},
		{"wrong target", material.observer, strings.Replace(valid, `"targetId":"target"`, `"targetId":"other-target"`, 1), http.StatusForbidden},
		{"numeric generation", material.observer, strings.Replace(valid, `"9223372036854775807"`, `9223372036854775807`, 1), http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := material.postRawWithPeer(t, server, AppliedPath, tls.VersionTLS13, test.peer, test.body); got != test.status {
				t.Errorf("status = %d, want %d", got, test.status)
			}
		})
	}
	badPin, err := NewAppliedClient(material.config(server, workloadPeer, material.observer))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := badPin.ReadAppliedSlot(t.Context(), scope, edit.Fence, edit.Slot.TargetID); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
		t.Fatalf("applied edit with wrong server pin = %+v, error = %v", got, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("applied reader called %d times before the stale-fence request", got)
	}
	stale := edit.Fence
	stale.Generation--
	if got, err := client.ReadAppliedSlot(t.Context(), scope, stale, edit.Slot.TargetID); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
		t.Fatalf("applied edit with stale fence = %+v, error = %v", got, err)
	}
	wrongFence := strings.Replace(valid, `"controllerId":"controller"`, `"controllerId":"another"`, 1)
	if got := material.postRawWithPeer(t, server, AppliedPath, tls.VersionTLS13, material.observer, wrongFence); got != http.StatusServiceUnavailable {
		t.Fatalf("status with an owner reply for another fence = %d", got)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("applied reader called %d times, want 3", got)
	}
}

func TestAppliedClientRejectsInexactReply(t *testing.T) {
	scope, edit := testEdit()
	material := testCredentials(t)
	for _, test := range []struct {
		name  string
		alter func(*appliedResponse)
	}{
		{"scope", func(r *appliedResponse) { r.Scope.Address.AccountID = "other-account" }},
		{"fence", func(r *appliedResponse) { r.Edit.Fence.Generation-- }},
		{"target", func(r *appliedResponse) { r.Edit.Slot.TargetID, r.Edit.Change.TargetID = "another", "another" }},
		{"zero epoch", func(r *appliedResponse) { r.Edit.Epoch, r.Edit.Change.PreviousEpoch = 0, 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := appliedResponse{Version: wireVersion, Scope: wireScope(scope), Edit: wireEdit(edit)}
			test.alter(&reply)
			server := material.serve(t, material.route, jsonReply(t, reply), 0)
			client, err := NewAppliedClient(material.config(server, routePeer, material.observer))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadAppliedSlot(t.Context(), scope, edit.Fence, edit.Slot.TargetID); got != (routeledger.SlotEdit{}) || err != routeledger.ErrUnavailable {
				t.Fatalf("applied edit = %+v, error = %v", got, err)
			}
		})
	}
}

type permitFunc func(context.Context, routeledger.Scope, routeledger.Fence, string, string, string) (routeledger.SlotEdit, error)

func (f permitFunc) ReadReservedSlotEdit(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
	target, command, digest string) (routeledger.SlotEdit, error) {
	return f(ctx, scope, fence, target, command, digest)
}

type appliedFunc func(context.Context, routeledger.Fence, string) (routeledger.SlotEdit, error)

func (f appliedFunc) ReadAppliedSlot(ctx context.Context, fence routeledger.Fence, target string) (routeledger.SlotEdit, error) {
	return f(ctx, fence, target)
}

type settlementFunc func(context.Context, routeledger.Scope, routeledger.SlotEdit) (routeledger.SlotEditResult, error)

func (f settlementFunc) ConfirmSlotSettlement(ctx context.Context, scope routeledger.Scope, edit routeledger.SlotEdit) (routeledger.SlotEditResult, error) {
	return f(ctx, scope, edit)
}

func testDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func testEdit() (routeledger.Scope, routeledger.SlotEdit) {
	scope := routeledger.Scope{InstallationID: "installation", TargetID: "route-target", RouteID: "route", RouteVersion: "v1",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}}
	edit := routeledger.SlotEdit{
		Slot:  routeledger.DeploymentSlot{TargetID: "target", ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment"},
		Fence: routeledger.Fence{Generation: math.MaxInt64, Revision: 9, TargetsDigest: testDigest("b"), ControllerID: "controller"},
		Change: routeledger.SlotChange{TargetID: "target", CommandID: "command", ChangeDigest: testDigest("c"),
			PreviousEpoch: math.MaxInt64 - 1}, Epoch: math.MaxInt64,
	}
	return scope, edit
}

func permitBody(t *testing.T, scope routeledger.Scope, edit routeledger.SlotEdit) string {
	t.Helper()
	request := permitRequest{Version: wireVersion, Scope: wireScope(scope), Fence: wireFence(edit.Fence),
		TargetID: edit.Slot.TargetID, CommandID: edit.Change.CommandID, ChangeDigest: edit.Change.ChangeDigest}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func jsonReply(t *testing.T, value any) http.Handler {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
}

type credentials struct {
	roots                                 *x509.CertPool
	route, workload, controller, observer tls.Certificate
}

func testCredentials(t *testing.T) credentials {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	issue := func(serial int64, peer string) tls.Certificate {
		pub, peerKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		uri, err := url.Parse(peer)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, URIs: []*url.URL{uri}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, rootCert, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: peerKey}
	}
	return credentials{roots: roots, route: issue(2, routePeer), workload: issue(3, workloadPeer),
		controller: issue(4, controller), observer: issue(5, observerPeer)}
}

func (m credentials) serve(t *testing.T, cert tls.Certificate, handler http.Handler, maxVersion uint16) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: maxVersion, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: m.roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func (m credentials) config(server *httptest.Server, peer string, cert tls.Certificate) ownerhttp.Config {
	return ownerhttp.Config{Origin: server.URL, PeerURI: peer, RootCAs: m.roots, ClientCertificate: cert}
}

func (m credentials) postRaw(t *testing.T, server *httptest.Server, path string, version uint16, body string) int {
	t.Helper()
	return m.postRawWithPeer(t, server, path, version, m.workload, body)
}

func (m credentials) postRawWithPeer(t *testing.T, server *httptest.Server, path string, version uint16, peer tls.Certificate, body string) int {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: m.roots, Certificates: []tls.Certificate{peer}, MinVersion: version, MaxVersion: version,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	result, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	if _, err := io.Copy(io.Discard, result.Body); err != nil {
		t.Fatal(err)
	}
	return result.StatusCode
}

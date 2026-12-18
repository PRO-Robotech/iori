// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestWorkloadPlanPolicyWirePreservesExactScope(t *testing.T) {
	f := newWorkloadDeploymentFixture(t)
	plan := *f.approved
	const runtimeCaller = "spiffe://fixture.test/iori-proxy/plan-reader"
	const adjacent = int64(1<<53 + 1)
	plan.Scope.AssignmentGeneration, plan.Scope.SpecRevision = adjacent, adjacent+1
	const caller = "spiffe://fixture.test/iori-controller/plan"
	evidence := WorkloadPlanPolicyEvidence{Applied: Revision{Number: adjacent, Digest: journalTestDigest("c")}, ScopedDigest: journalTestDigest("e")}
	plan.ACLDigest = evidence.ScopedDigest
	calls := 0
	var readErr error
	handler, err := NewWorkloadPlanPolicyHandler(f.reader.slot.key.InstallationID, []string{caller, runtimeCaller}, time.Second,
		func(_ context.Context, got *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error) {
			calls++
			if got.Scope != plan.Scope || got.LaunchPlanDigest != plan.LaunchPlanDigest {
				t.Fatalf("policy lookup changed the scope: %+v", got.Scope)
			}
			return evidence, readErr
		})
	if err != nil {
		t.Fatal(err)
	}
	request := workloadPolicyRequest{Version: workloadPolicyWireVersion, InstallationID: f.reader.slot.key.InstallationID,
		AttemptID: "d9533219-662e-49cb-8930-905e40c5aad8", Plan: plan}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	peer := policyWireCertificate(t, caller).Leaf
	post := func(body []byte, peer *x509.Certificate) *httptest.ResponseRecorder {
		t.Helper()
		recorded := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, WorkloadPlanPolicyPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{peer},
			VerifiedChains: [][]*x509.Certificate{{peer}}}
		handler.ServeHTTP(recorded, req)
		return recorded
	}
	out := post(raw, peer)
	var reply workloadPolicyReply
	if out.Code != http.StatusOK || !decodeWorkloadPolicyJSON(out.Body.Bytes(), &reply) ||
		reply.Revision != adjacent || reply.ACLDigest != evidence.Applied.Digest || reply.ScopedDigest != evidence.ScopedDigest ||
		reply.RequestDigest != workloadPolicyRequestDigest(raw) || reply.AttemptID != request.AttemptID {
		t.Fatalf("valid Iori policy round trip failed: %d / %s", out.Code, out.Body)
	}
	duplicate := append([]byte(`{"version":2,`), raw[1:]...)
	if got := post(duplicate, peer).Code; got != http.StatusBadRequest {
		t.Fatalf("duplicate JSON member returned %d", got)
	}
	if got := post(raw, policyWireCertificate(t, "spiffe://fixture.test/other").Leaf).Code; got != http.StatusForbidden || calls != 1 {
		t.Fatalf("unauthorized policy lookup returned %d after %d authority calls", got, calls)
	}
	runtimePeer := policyWireCertificate(t, runtimeCaller).Leaf
	if got := post(raw, runtimePeer).Code; got != http.StatusOK || calls != 2 {
		t.Fatalf("runtime policy lookup returned %d after %d authority calls", got, calls)
	}
	for _, tc := range []struct {
		name, seal string
		err        error
	}{
		{name: "seal mismatch", seal: journalTestDigest("f")},
		{name: "inventory unavailable", seal: evidence.ScopedDigest, err: ErrProjectionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pending := request
			pending.Plan.ACLDigest = tc.seal
			body, err := json.Marshal(pending)
			if err != nil {
				t.Fatal(err)
			}
			readErr = tc.err
			before := calls
			rejected := post(body, runtimePeer)
			if rejected.Code != http.StatusServiceUnavailable || rejected.Body.Len() != 0 || calls-before != 1 {
				t.Fatalf("policy read returned %d with %d response bytes and %d reads, want empty 503 after one read",
					rejected.Code, rejected.Body.Len(), calls-before)
			}
		})
	}
}

func TestWorkloadPlanPolicyClientReadsBothDigests(t *testing.T) {
	f := newWorkloadDeploymentFixture(t)
	plan := *f.approved
	installation := f.reader.slot.key.InstallationID
	const caller, peer = "spiffe://fixture.test/iori-controller/plan", "spiffe://fixture.test/iori-proxy/proof"
	evidence := WorkloadPlanPolicyEvidence{
		Applied: Revision{Number: 8, Digest: journalTestDigest("c")}, ScopedDigest: journalTestDigest("e"),
	}
	unavailableSeal := journalTestDigest("d")
	var reads atomic.Int32
	check := func(ctx context.Context, got *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error) {
		reads.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= 3*time.Second || time.Until(deadline) > WorkloadPlanPolicyTimeout {
			t.Error("composite policy read did not receive its own bounded deadline")
		}
		if got.ACLDigest == unavailableSeal {
			return WorkloadPlanPolicyEvidence{}, ErrProjectionUnavailable
		}
		return evidence, nil
	}
	if _, err := NewWorkloadPlanPolicyHandler(installation, []string{caller}, WorkloadPlanPolicyTimeout+1, check); err == nil {
		t.Fatal("excessive policy proof deadline accepted")
	}
	handler, err := NewWorkloadPlanPolicyHandler(installation, []string{caller}, WorkloadPlanPolicyTimeout-time.Second, check)
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, clientCertificate := policyWireCertificate(t, peer), policyWireCertificate(t, caller)
	serverRoots, clientRoots := x509.NewCertPool(), x509.NewCertPool()
	serverRoots.AddCert(serverCertificate.Leaf)
	clientRoots.AddCert(clientCertificate.Leaf)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCertificate},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := ownerhttp.Config{
		Origin: server.URL, PeerURI: peer, ClientCertificate: clientCertificate, RootCAs: serverRoots, Timeout: WorkloadPlanPolicyTimeout + 1,
	}
	if _, err := NewWorkloadPlanPolicyClient(transport, installation); err == nil {
		t.Fatal("excessive policy client deadline accepted")
	}
	transport.Timeout = WorkloadPlanPolicyTimeout
	client, err := NewWorkloadPlanPolicyClient(transport, installation)
	if err != nil {
		t.Fatal(err)
	}
	plan.ACLDigest = ""
	if digest, err := client.ReadAppliedDigest(t.Context(), &plan); err != nil || digest != evidence.ScopedDigest {
		t.Fatalf("new plan seal = %s, %v", digest, err)
	}
	plan.ACLDigest = evidence.ScopedDigest
	if read, err := client.ReadAppliedEvidence(t.Context(), &plan); err != nil || read != evidence {
		t.Fatalf("proof for scoped seal = %+v, %v", read, err)
	}
	if revision, err := client.ReadAppliedRevision(t.Context(), &plan); err != nil || revision != evidence.Applied {
		t.Fatalf("current application revision = %+v, %v", revision, err)
	}
	plan.ACLDigest = evidence.Applied.Digest
	if digest, err := client.ReadAppliedDigest(t.Context(), &plan); !errors.Is(err, ErrProjectionUnavailable) || digest != "" {
		t.Fatalf("application-wide digest accepted as a slot seal: %s, %v", digest, err)
	}
	for _, tc := range []struct {
		name, seal string
	}{
		{name: "unrelated plan seal", seal: journalTestDigest("f")},
		{name: "unavailable proof", seal: unavailableSeal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan.ACLDigest = tc.seal
			before := reads.Load()
			read, err := client.ReadAppliedEvidence(t.Context(), &plan)
			if !errors.Is(err, ErrProjectionUnavailable) || read != (WorkloadPlanPolicyEvidence{}) || reads.Load()-before != 1 {
				t.Fatalf("got evidence %+v, error %v and %d reads, want unavailable after one read",
					read, err, reads.Load()-before)
			}
		})
	}
}

func policyWireCertificate(t *testing.T, identity string) tls.Certificate {
	t.Helper()
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1), URIs: []*url.URL{uri},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:   time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	raw, err := x509.CreateCertificate(rand.Reader, &template, &template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: certificate}
}

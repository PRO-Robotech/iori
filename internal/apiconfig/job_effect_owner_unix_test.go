//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestJobEffectOwnerLoadsDedicatedTransitionSigner(t *testing.T) {
	directory := protectedFixtureDir(t)
	public, ordinary, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, transition, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := jobEffectConfiguration{InstallationID: "installed", TargetID: "job-target",
		Proofs: AssignmentProof{Audience: "job-audience", Keys: []ProofKey[FenceScope]{{
			Issuer: "job-owner", KeyID: "ordinary", PublicKey: base64.RawURLEncoding.EncodeToString(public),
			Scopes: []FenceScope{{Kind: "jobs", TargetID: "job-target", Mechanism: jobledger.FenceMechanism}},
		}}},
		Signer: effectSigner{Issuer: "job-owner", KeyID: "ordinary", SeedFile: writeFile(t, directory, "job-ordinary-seed", ordinary.Seed(), 0400)},
	}
	if verifier, signer, cutover, err := cfg.proofTrust(); err != nil || verifier == nil || signer == nil || cutover != nil {
		t.Fatalf("ordinary profile did not load: %v", err)
	}
	cfg.TransitionSigner = &effectSigner{Issuer: "job-owner", KeyID: "policy-cutover",
		SeedFile: writeFile(t, directory, "job-transition-seed", transition.Seed(), 0400)}
	if _, _, cutover, err := cfg.proofTrust(); err != nil || cutover == nil {
		t.Fatalf("dedicated transition profile did not load: %v", err)
	}
	cfg.TransitionSigner.SeedFile = writeFile(t, directory, "job-copied-seed", ordinary.Seed(), 0400)
	if _, _, cutover, err := cfg.proofTrust(); err == nil || cutover != nil {
		t.Fatal("ordinary key material was accepted as a transition key")
	}
}

func TestJobAdmissionListenerPinsKubernetesAPIServer(t *testing.T) {
	const apiServerURI = "spiffe://installed.test/kubernetes/apiserver"
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, caFile, caKey, "server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	apiserver := effectTestCertificate(t, directory, caFile, caKey, "apiserver", apiServerURI, x509.ExtKeyUsageClientAuth, 3)
	controller := effectTestCertificate(t, directory, caFile, caKey, "controller", effectTestControlURI, x509.ExtKeyUsageClientAuth, 4)
	listener := effectTestListener(t)
	profile := jobListener(ControllerListener{Address: listener.Addr().String(),
		CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: caFile}, apiServerURI)
	httpServer, err := profile.open("Job admission webhook", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	httpServer.Handler = jobWebhook(apiServerURI, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	effectTestServe(t, httpServer, listener)

	request := func(t *testing.T, material MTLS, path string, wantStatus int) {
		t.Helper()
		trust, err := material.Load()
		if err != nil {
			t.Fatal(err)
		}
		transport := &http.Transport{TLSClientConfig: trust}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: time.Second}
		response, err := client.Post("https://"+listener.Addr().String()+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			if wantStatus == 0 {
				return
			}
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != wantStatus {
			t.Fatalf("status %d, want %d", response.StatusCode, wantStatus)
		}
	}
	t.Run("pinned peer exact path", func(t *testing.T) { request(t, apiserver, jobAdmissionPath, http.StatusNoContent) })
	t.Run("different verified peer", func(t *testing.T) { request(t, controller, jobAdmissionPath+"?timeout=5s", 0) })
	t.Run("escaped path", func(t *testing.T) { request(t, apiserver, "/v1/%61dmission", http.StatusNotFound) })
	for _, query := range []string{"timeout=1s", "timeout=5s", "timeout=30s"} {
		t.Run(query, func(t *testing.T) {
			request(t, apiserver, jobAdmissionPath+"?"+query, http.StatusNoContent)
		})
	}
	for _, test := range []struct {
		name  string
		query string
	}{
		{"bare question mark", ""},
		{"missing timeout value", "timeout="},
		{"zero timeout", "timeout=0s"},
		{"timeout above admission limit", "timeout=31s"},
		{"fractional timeout", "timeout=2.5s"},
		{"noncanonical timeout", "timeout=5000ms"},
		{"malformed encoding", "timeout=%ZZ"},
		{"duplicate timeout", "timeout=5s&timeout=5s"},
		{"foreign parameter", "extra=5s"},
		{"timeout with foreign parameter", "timeout=5s&extra=5s"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request(t, apiserver, jobAdmissionPath+"?"+test.query, http.StatusNotFound)
		})
	}
	t.Run("wall clock validity verified again", func(t *testing.T) {
		trust, err := apiserver.Load()
		if err != nil {
			t.Fatal(err)
		}
		leaf := *trust.Certificates[0].Leaf
		leaf.NotAfter = time.Now().Add(-time.Second)
		req := httptest.NewRequest(http.MethodPost, jobAdmissionPath, nil)
		req.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{&leaf},
			VerifiedChains: [][]*x509.Certificate{{&leaf}}}
		response := httptest.NewRecorder()
		httpServer.Handler.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden {
			t.Fatalf("status %d from stale mTLS connection", response.Code)
		}
	})
	if got := calls.Load(); got != 4 {
		t.Fatalf("admission handler called %d times, want 4", got)
	}
}

func TestJobEffectOwnerProfileSeparatesListenersAndCredentials(t *testing.T) {
	const profile = `{
		"version":1,"timeout":"10s",
		"control":{"address":":9443"},
		"reader":{"address":":9444","certificateFile":"/keys/read.crt","keyFile":"/keys/read.key","clientCAFile":"/keys/read-ca.crt","peerUri":"spiffe://installed.test/iori/job-read"},
		"webhook":{"address":":9445","certificateFile":"/keys/webhook.crt","keyFile":"/keys/webhook.key","clientCAFile":"/keys/webhook-ca.crt","peerUri":"spiffe://installed.test/kubernetes/apiserver","writer":{"username":"system:serviceaccount:iori:job-writer"},"statusWriter":{"username":"system:serviceaccount:kube-system:job-controller"}},
		"controller":{"controlPeerUri":"spiffe://installed.test/controller/job-control","connection":{"peerUri":"spiffe://installed.test/iori/private"},"bearerFile":"/keys/controller-token"},
		"kubernetes":{"tokenFile":"/keys/kubernetes-write","readTokenFile":"/keys/kubernetes-read"},
		"authority":{"origin":"https://job-platform.test:9443","path":"/internal/job-platform/v1:observe","peerUri":"spiffe://installed.test/platform/job-authority","tls":{"caFile":"/keys/authority-ca.crt"},"protectedLaunch":true},
		"wal":{"owner":{"peerUri":"spiffe://installed.test/wal/authority"},"timeout":"2s"}
	}`
	var cfg jobEffectConfiguration
	if err := decodeStrictJSON([]byte(profile), &cfg, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Webhook == nil || cfg.Webhook.listener().Address != ":9445" || cfg.Authority.Path != "/internal/job-platform/v1:observe" ||
		!cfg.Authority.ProtectedLaunch || cfg.Reader.ClientCAFile != "/keys/read-ca.crt" {
		t.Fatalf("private owner profile was not decoded")
	}
	t.Run("reject listener collision", func(t *testing.T) {
		copy := cfg
		copy.Reader.Address = copy.Control.Address
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused listener address accepted")
		}
	})
	t.Run("reject shared peer", func(t *testing.T) {
		copy := cfg
		copy.Reader.PeerURI = copy.Webhook.PeerURI
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused kube-apiserver identity accepted")
		}
	})
	t.Run("active run readers have independent identities", func(t *testing.T) {
		copy := cfg
		copy.ActiveRunPeers = []string{"spiffe://installed.test/owner/protected-delivery", "spiffe://installed.test/owner/protected-vault-route"}
		if _, err := copy.validate(); err != nil {
			t.Fatal(err)
		}
		for _, reused := range []string{copy.ActiveRunPeers[0], copy.Reader.PeerURI, copy.Controller.ControlPeerURI, copy.Webhook.PeerURI} {
			copy.ActiveRunPeers[1] = reused
			if _, err := copy.validate(); err == nil {
				t.Fatalf("active run read accepted reused peer %q", reused)
			}
		}
	})
	t.Run("reject reused write token for observations", func(t *testing.T) {
		copy := cfg
		copy.Kubernetes.ReadTokenFile = copy.Kubernetes.TokenFile
		if _, err := copy.validate(); err == nil {
			t.Fatal("reused Kubernetes writer credential accepted")
		}
	})
	t.Run("additional owner relies on shared namespace guard", func(t *testing.T) {
		copy := cfg
		copy.Webhook = nil
		if _, err := copy.validate(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestActiveRunReaderOnJobOwnerMTLSListener(t *testing.T) {
	const outcomePeer = "spiffe://installed.test/iori/job-read"
	const activeRunPeer = "spiffe://installed.test/owner/protected-delivery"
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, caFile, caKey, "server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	delivery := effectTestCertificate(t, directory, caFile, caKey, "delivery", activeRunPeer, x509.ExtKeyUsageClientAuth, 3)
	outcomes := effectTestCertificate(t, directory, caFile, caKey, "outcomes", outcomePeer, x509.ExtKeyUsageClientAuth, 4)
	listener := effectTestListener(t)
	profile := jobListener(ControllerListener{Address: listener.Addr().String(),
		CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: caFile}, outcomePeer)
	httpServer, err := profile.open("Job effect readback", 3*time.Second, activeRunPeer)
	if err != nil {
		t.Fatal(err)
	}
	scope := jobledger.Scope{InstallationID: "installed", OwnerID: "owner", TargetID: "job-target",
		Address: store.Address{AccountID: "account-1", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: scope.Address, ComponentID: "once", RunKey: "run_42"}
	digest := "sha256:" + strings.Repeat("1", 64)
	want := jobledger.ActiveRunQuery{Gate: jobledger.Gate{Scope: scope, Pair: jobledger.Pair{
		Generation: 7, Revision: 11, TargetsDigest: digest}, ControllerID: "controller-7", Open: true}, Key: key,
		DefinitionDigest: digest, ChangeDigest: digest, JobUID: "7b993709-0bcf-49fb-9a87-e6e292ee6080",
		Slot: jobledger.Slot{ClusterID: "cluster", Namespace: scope.Address.AccountID, NamespaceUID: "namespace-uid", Name: jobledger.JobName(key)}}
	var calls atomic.Int32
	cfg := jobEffectConfiguration{Reader: profile, Controller: effectController{ID: want.Gate.ControllerID},
		ActiveRunPeers: []string{activeRunPeer}, Timeout: Duration(3 * time.Second)}
	httpServer.Handler, err = cfg.readbackHandler(scope, activeRunOutcomeFixture{gate: want.Gate},
		activeJobObserver(func(_ context.Context, observed jobledger.ActiveRunQuery) error {
			calls.Add(1)
			if observed != want {
				return jobledger.ErrDenied
			}
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	effectTestServe(t, httpServer, listener)
	for _, test := range []struct {
		name     string
		material MTLS
		wantErr  error
	}{
		{name: "delivery peer", material: delivery},
		{name: "outcome peer", material: outcomes, wantErr: jobledger.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, err := test.material.Load()
			if err != nil {
				t.Fatal(err)
			}
			client, err := jobeffectapi.NewActiveRunClient(ownerhttp.Config{Origin: "https://" + listener.Addr().String(),
				RootCAs: trust.RootCAs, ClientCertificate: trust.Certificates[0], PeerURI: effectTestServerURI})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.ObserveActiveRun(t.Context(), want); !errors.Is(err, test.wantErr) {
				t.Fatalf("observe = %v, want %v", err, test.wantErr)
			}
		})
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("observer called %d times, want 1", got)
	}
	legacy := fmt.Sprintf(`{"version":1,"requestId":"original-read","scope":{"installationId":%q,`+
		`"address":{"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q},`+
		`"assignmentGeneration":"7","specRevision":"11","protectedTargetsDigest":%q},`+
		`"items":[{"itemId":"job-result","target":{"kind":"jobs","targetId":%q},"kind":"job",`+
		`"selector":{"componentId":"once","runKey":"run_42","runDefinitionDigest":%q,"executionEvidenceRef":"result-ref"}}]}`,
		scope.InstallationID, scope.Address.AccountID, scope.Address.ProjectID, scope.Address.ApplicationID,
		scope.Address.EnvironmentID, digest, scope.TargetID, digest)
	for _, test := range []struct {
		name     string
		material MTLS
		status   int
	}{
		{name: "outcome reader still reads", material: outcomes, status: http.StatusOK},
		{name: "delivery peer cannot read outcomes", material: delivery, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, err := test.material.Load()
			if err != nil {
				t.Fatal(err)
			}
			transport := &http.Transport{TLSClientConfig: trust}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: time.Second}
			response, err := client.Post("https://"+listener.Addr().String()+"/v1/readback", "application/json", strings.NewReader(legacy))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != test.status ||
				(test.status == http.StatusOK && !strings.Contains(string(body), `"result":"missing_or_mismatch"`)) {
				t.Fatalf("legacy readback = %d %s, %v", response.StatusCode, body, err)
			}
		})
	}
}

type activeJobObserver func(context.Context, jobledger.ActiveRunQuery) error

func (f activeJobObserver) ObserveActiveRun(ctx context.Context, query jobledger.ActiveRunQuery) error {
	return f(ctx, query)
}

type activeRunOutcomeFixture struct{ gate jobledger.Gate }

func (f activeRunOutcomeFixture) ReadGate(context.Context, jobledger.Scope) (*jobledger.Gate, error) {
	return &f.gate, nil
}

func (activeRunOutcomeFixture) ReadOutcomes(_ context.Context, keys []jobledger.Key) ([]*jobledger.OutcomeRecord, error) {
	return make([]*jobledger.OutcomeRecord, len(keys)), nil
}

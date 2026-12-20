// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	ownerPath = "/internal/job-platform/v1:observe"
	ownerPeer = "spiffe://test.example/authorities/jobs"
	jobDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	jobImage  = "registry.example/team/job@" + jobDigest
)

func TestReadJobPlanBindsSavedSnapshotAndValidatesRender(t *testing.T) {
	query, ticket := testQuery(t)
	template := testPodTemplate("")
	plan := map[string]any{
		"slot": map[string]string{
			"clusterId": ticket.Slot.ClusterID, "namespace": ticket.Slot.Namespace,
			"namespaceUid": ticket.Slot.NamespaceUID, "name": ticket.Slot.Name,
		},
		"imageDigest": jobDigest, "podTemplate": template,
	}
	for _, test := range []struct {
		name   string
		edit   func(map[string]any, map[string]any)
		expect error
	}{
		{name: "approved"},
		{name: "denied", edit: func(response, _ map[string]any) {
			response["outcome"] = "denied"
			delete(response, "data")
		}, expect: jobledger.ErrDenied},
		{name: "cross request", edit: func(response, _ map[string]any) {
			response["requestDigest"] = jobDigest
		}, expect: jobledger.ErrUnavailable},
		{name: "different operation", edit: func(response, _ map[string]any) {
			response["operation"] = "verifyRunTemplate"
		}, expect: jobledger.ErrUnavailable},
		{name: "stale", edit: func(response, _ map[string]any) {
			response["observedAt"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
		}, expect: jobledger.ErrUnavailable},
		{name: "future", edit: func(response, _ map[string]any) {
			response["observedAt"] = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
		}, expect: jobledger.ErrUnavailable},
		{name: "missing render", edit: func(response, _ map[string]any) {
			delete(response, "data")
		}, expect: jobledger.ErrUnavailable},
		{name: "changed image", edit: func(_, data map[string]any) {
			data["imageDigest"] = "sha256:" + strings.Repeat("b", 64)
		}, expect: jobledger.ErrUnavailable},
		{name: "wrong service account", edit: func(_, data map[string]any) {
			data["podTemplate"] = json.RawMessage(bytes.ReplaceAll(template, []byte(ticket.Key.Address.ApplicationID), []byte("different")))
		}, expect: jobledger.ErrUnavailable},
		{name: "unknown field", edit: func(response, _ map[string]any) {
			response["explanation"] = "discard this unrecognized response"
		}, expect: jobledger.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := authorityClient(t, ownerPeer, func(raw []byte) any {
				request := requestFields(t, raw, "readJobPlan")
				input := request["input"].(map[string]any)
				gate := input["gate"].(map[string]any)
				key := input["key"].(map[string]any)
				snapshot := input["snapshot"].(map[string]any)
				if gate["controllerId"] != query.Gate.ControllerID || gate["open"] != true ||
					gate["pair"].(map[string]any)["targetsDigest"] != query.Gate.Pair.TargetsDigest ||
					key["runKey"] != query.Key.RunKey || input["definitionDigest"] != query.DefinitionDigest ||
					snapshot["specDigest"] != query.Current.GetSpecDigest() ||
					snapshot["snapshotDigest"] == "" || bytes.Contains(raw, []byte("desired-command-never-forwarded")) {
					t.Error("request omitted identity or forwarded snapshot contents")
				}
				data := make(map[string]any)
				for name, value := range plan {
					data[name] = value
				}
				response := decision(raw, "readJobPlan", data)
				if test.edit != nil {
					test.edit(response, data)
				}
				return response
			})
			got, err := c.ReadJobPlan(t.Context(), query)
			if !errors.Is(err, test.expect) {
				t.Fatalf("read plan error = %v, want %v", err, test.expect)
			}
			if err == nil && (got == nil || got.Gate != query.Gate || got.Key != query.Key ||
				got.DefinitionDigest != query.DefinitionDigest || got.Plan.Slot != ticket.Slot || got.Plan.ImageDigest != jobDigest) {
				t.Fatalf("approved plan failed to retain exact requested identity")
			}
		})
	}
}

func TestVerifyRunTemplateSendsOnlyExactTicketAndCommitment(t *testing.T) {
	_, ticket := testQuery(t)
	a := testPodTemplate(`,"terminationGracePeriodSeconds":9007199254740992`)
	b := testPodTemplate(`,"terminationGracePeriodSeconds":9007199254740993`)
	var mu sync.Mutex
	var digests, nonces []string
	c := authorityClient(t, ownerPeer, func(raw []byte) any {
		request := requestFields(t, raw, "verifyRunTemplate")
		input := request["input"].(map[string]any)
		entry := input["ticket"].(map[string]any)
		if entry["changeDigest"] != ticket.ChangeDigest || entry["runMarker"] != ticket.RunMarker ||
			input["jobUid"] != "exact-job-uid" || bytes.Contains(raw, []byte("mutator-secret-never-forwarded")) ||
			bytes.Contains(raw, []byte("terminationGracePeriodSeconds")) {
			t.Error("request omitted ticket identity or forwarded pod template content")
		}
		mu.Lock()
		digests = append(digests, input["templateDigest"].(string))
		nonces = append(nonces, request["nonce"].(string))
		mu.Unlock()
		return decision(raw, "verifyRunTemplate", nil)
	})
	for _, template := range []json.RawMessage{a, b, a} {
		if err := c.VerifyRunTemplate(t.Context(), ticket, template); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(digests) != 3 || digests[0] == digests[1] || digests[0] != digests[2] || nonces[0] == nonces[2] {
		t.Fatal("exact template identities or per-call nonce did not distinguish the requests")
	}
}

func TestVerifyRunTemplateRejectsReplayAndIncorrectPeer(t *testing.T) {
	_, ticket := testQuery(t)
	template := testPodTemplate("")
	var mu sync.Mutex
	var response map[string]any
	replay := authorityClient(t, ownerPeer, func(raw []byte) any {
		mu.Lock()
		defer mu.Unlock()
		if response == nil {
			response = decision(raw, "verifyRunTemplate", nil)
		}
		return response
	})
	if err := replay.VerifyRunTemplate(t.Context(), ticket, template); err != nil {
		t.Fatal(err)
	}
	if err := replay.VerifyRunTemplate(t.Context(), ticket, template); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("replayed decision = %v", err)
	}
	replay.Close()
	if err := replay.VerifyRunTemplate(t.Context(), ticket, template); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("closed client = %v", err)
	}
	wrong := authorityClient(t, "spiffe://test.example/authorities/different", func([]byte) any {
		t.Error("wrong peer received an application request")
		return nil
	})
	if err := wrong.VerifyRunTemplate(t.Context(), ticket, template); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("incorrect peer = %v", err)
	}
}

func TestVerifyRunTemplateRejectsAmbiguousTemplatesAndReceipts(t *testing.T) {
	_, ticket := testQuery(t)
	ambiguous := testPodTemplate(`,"restartPolicy":"Never"`)
	c := authorityClient(t, ownerPeer, func([]byte) any {
		t.Error("ambiguous template reached authority")
		return nil
	})
	if err := c.VerifyRunTemplate(t.Context(), ticket, ambiguous); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("ambiguous template = %v", err)
	}
	c = authorityClient(t, ownerPeer, func(raw []byte) any {
		body, err := json.Marshal(decision(raw, "verifyRunTemplate", nil))
		if err != nil {
			t.Error(err)
		}
		return json.RawMessage(append(body[:len(body)-1], []byte(`,"outcome":"approved"}`)...))
	})
	if err := c.VerifyRunTemplate(t.Context(), ticket, testPodTemplate("")); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("ambiguous decision = %v", err)
	}
}

func TestConfirmOutcomeRequiresIndependentTerminalProof(t *testing.T) {
	_, ticket := testQuery(t)
	start := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	complete := start.Add(time.Minute)
	physical := jobledger.Physical{UID: "exact-job-uid", Kind: jobledger.PhysicalRun}
	observation := kubeobserve.JobObservation{
		Name: ticket.Slot.Name, Namespace: ticket.Slot.Namespace, NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID),
		UID: kubeobserve.UID(physical.UID), ResourceVersion: "92547409931234567", Succeeded: 1, Suspend: proto.Bool(false),
		StartTime: &start, CompletionTime: &complete,
		Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True", LastTransitionTime: &complete}},
	}
	for _, test := range []struct {
		name         string
		fenceClaimed bool
		edit         func(map[string]any)
		wantErr      error
	}{
		{name: "approved, claimed fence also closed", fenceClaimed: true},
		{name: "approved, fence was never claimed"},
		{name: "in-flight claimed fence", fenceClaimed: true, edit: func(proof map[string]any) {
			proof["fenceDispatchClosed"] = false
		}, wantErr: jobledger.ErrUnavailable},
		{name: "terminal Job without effect drain", edit: func(proof map[string]any) {
			proof["effectsDrained"] = false
		}, wantErr: jobledger.ErrUnavailable},
		{name: "unknown retained slot", edit: func(proof map[string]any) {
			delete(proof, "slotRetained")
		}, wantErr: jobledger.ErrUnavailable},
		{name: "unverified runtime manifest", edit: func(proof map[string]any) {
			proof["runtimeImageVerified"] = false
		}, wantErr: jobledger.ErrUnavailable},
		{name: "unverified pod lineage", edit: func(proof map[string]any) {
			proof["podLineageVerified"] = false
		}, wantErr: jobledger.ErrUnavailable},
		{name: "unverified bindings", edit: func(proof map[string]any) {
			proof["bindingsVerified"] = false
		}, wantErr: jobledger.ErrUnavailable},
		{name: "null bindings", edit: func(proof map[string]any) {
			proof["bindings"] = nil
		}, wantErr: jobledger.ErrUnavailable},
		{name: "invalid binding version", edit: func(proof map[string]any) {
			proof["bindings"] = []jobledger.OutcomeBinding{{Kind: "config", ID: "icf-00000000000000001", Version: "01", Slot: "SETTINGS"}}
		}, wantErr: jobledger.ErrUnavailable},
		{name: "different outcome", edit: func(proof map[string]any) {
			proof["state"] = jobledger.Failed
		}, wantErr: jobledger.ErrUnavailable},
		{name: "different completion time", edit: func(proof map[string]any) {
			proof["completedAt"] = complete.Add(-time.Second).Format(time.RFC3339Nano)
		}, wantErr: jobledger.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := authorityClient(t, ownerPeer, func(raw []byte) any {
				request := requestFields(t, raw, "confirmOutcome")
				input := request["input"].(map[string]any)
				source := input["observation"].(map[string]any)
				if input["fenceClaimed"] != test.fenceClaimed || input["physical"].(map[string]any)["uid"] != physical.UID ||
					source["resourceVersion"] != string(observation.ResourceVersion) || source["namespaceUid"] != ticket.Slot.NamespaceUID ||
					source["name"] != ticket.Slot.Name || len(source["conditions"].([]any)) != 1 {
					t.Error("terminal request omitted native Job evidence or immutable slot identity")
				}
				proof := map[string]any{"state": jobledger.Succeeded, "runtimeImageDigest": jobDigest,
					"executionEvidenceRef": "execution-1", "outcomeRef": "outcome-1",
					"completedAt": complete.Format(time.RFC3339Nano), "bindings": []jobledger.OutcomeBinding{},
					"runtimeImageVerified": true, "podLineageVerified": true, "bindingsVerified": true,
					"effectsDrained": true, "slotRetained": true, "fenceDispatchClosed": true}
				if test.edit != nil {
					test.edit(proof)
				}
				return decision(raw, "confirmOutcome", proof)
			})
			got, err := c.ConfirmOutcome(t.Context(), ticket, physical, test.fenceClaimed, observation)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("terminal outcome error = %v, want %v", err, test.wantErr)
			}
			if err == nil && (got.State != jobledger.Succeeded || got.RuntimeImageDigest != jobDigest || got.Bindings == nil ||
				!got.CompletedAt.Equal(complete) || got.FenceDispatchClosed != test.fenceClaimed) {
				t.Fatal("terminal outcome did not preserve the independently attested facts")
			}
		})
	}
}

func TestConfirmOutcomeRejectsMismatchedNativeObservationBeforeAuthority(t *testing.T) {
	_, ticket := testQuery(t)
	complete := time.Now().UTC().Add(-time.Minute)
	physical := jobledger.Physical{UID: "original-uid", Kind: jobledger.PhysicalRun}
	observation := kubeobserve.JobObservation{
		Name: ticket.Slot.Name, Namespace: ticket.Slot.Namespace, NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID),
		UID: "replacement-uid", ResourceVersion: "50", Succeeded: 1, Suspend: proto.Bool(false), CompletionTime: &complete,
		Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True", LastTransitionTime: &complete}},
	}
	c := authorityClient(t, ownerPeer, func([]byte) any {
		t.Error("mismatched observation reached authority")
		return nil
	})
	if _, err := c.ConfirmOutcome(t.Context(), ticket, physical, false, observation); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("observation of replacement = %v", err)
	}
}

func TestConfirmOutcomeUsesFailedConditionTime(t *testing.T) {
	_, ticket := testQuery(t)
	failedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	physical := jobledger.Physical{UID: "exact-job-uid", Kind: jobledger.PhysicalRun}
	observation := kubeobserve.JobObservation{
		Name: ticket.Slot.Name, Namespace: ticket.Slot.Namespace, NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID),
		UID: kubeobserve.UID(physical.UID), ResourceVersion: "56", Failed: 1, Suspend: proto.Bool(false),
		Conditions: []kubeobserve.JobCondition{{Type: "Failed", Status: "True", LastTransitionTime: &failedAt}},
	}
	c := authorityClient(t, ownerPeer, func(raw []byte) any {
		request := requestFields(t, raw, "confirmOutcome")
		source := request["input"].(map[string]any)["observation"].(map[string]any)
		if source["completionTime"] != nil {
			t.Error("a failed native Job should use the condition timestamp")
		}
		return decision(raw, "confirmOutcome", map[string]any{
			"state": jobledger.Failed, "runtimeImageDigest": jobDigest, "executionEvidenceRef": "execution-failed",
			"outcomeRef": "outcome-failed", "completedAt": failedAt.Format(time.RFC3339Nano), "bindings": []jobledger.OutcomeBinding{},
			"runtimeImageVerified": true, "podLineageVerified": true, "bindingsVerified": true,
			"effectsDrained": true, "slotRetained": true, "fenceDispatchClosed": false,
		})
	})
	got, err := c.ConfirmOutcome(t.Context(), ticket, physical, false, observation)
	if err != nil || got.State != jobledger.Failed || !got.CompletedAt.Equal(failedAt) {
		t.Fatalf("failed Job outcome = %+v, %v", got, err)
	}
}

func testQuery(t *testing.T) (controllertarget.JobPlanQuery, jobledger.Ticket) {
	t.Helper()
	addr := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := jobledger.Scope{InstallationID: "installation", OwnerID: "job-owner", TargetID: "job-slot", Address: addr}
	labels, targetsDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: scope.TargetID}})
	if !ok {
		t.Fatal("invalid fixture target inventory")
	}
	gate := jobledger.Gate{Scope: scope, Pair: jobledger.Pair{Revision: 3, Generation: 2, TargetsDigest: targetsDigest},
		ControllerID: "controller", Open: true}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: addr, ComponentID: "job", RunKey: "run-123"}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: key.ComponentID, RunKey: proto.String(key.RunKey), Kind: "job", Image: jobImage,
		Command: &ioriv1.StringValues{Values: []string{"desired-command-never-forwarded"}},
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[key.ComponentID]
	query := controllertarget.JobPlanQuery{Gate: gate, Key: key, DefinitionDigest: definition, ProtectedTargets: labels,
		Current: &ioriv1.SpecSnapshot{Revision: gate.Pair.Revision, SpecDigest: normalized.Digest,
			NormalizationVersion: spec.Version3, Spec: normalized.Spec, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{
				ComponentId: key.ComponentID, Fingerprint: definition,
			}}}}
	ticket := jobledger.Ticket{Key: key, Scope: scope, Pair: gate.Pair, ControllerID: gate.ControllerID,
		DefinitionDigest: definition, ChangeDigest: jobDigest, ImageDigest: jobDigest,
		RunMarker: "run-" + strings.Repeat("c", 64), FenceMarker: "fence-" + strings.Repeat("d", 64),
		Slot: jobledger.Slot{ClusterID: "cluster", Namespace: addr.AccountID, NamespaceUID: "namespace-uid", Name: jobledger.JobName(key)}}
	return query, ticket
}

func testPodTemplate(extra string) json.RawMessage {
	return json.RawMessage(`{"metadata":{"labels":{"batch.kubernetes.io/controller-uid":"exact-job-uid"}},
		"spec":{"restartPolicy":"Never","serviceAccountName":"iap-00000000000000001",
		"automountServiceAccountToken":false,"containers":[{"name":"app","image":"` + jobImage + `",
		"env":[{"name":"VALUE","value":"mutator-secret-never-forwarded"}]}]` + extra + `}}`)
}

func requestFields(t *testing.T, raw []byte, operation string) map[string]any {
	t.Helper()
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil || out["version"] != float64(1) || out["operation"] != operation || out["nonce"] == "" {
		t.Error("unexpected request envelope")
	}
	return out
}

func decision(request []byte, operation string, data any) map[string]any {
	digest := sha256.Sum256(request)
	response := map[string]any{"version": 1, "operation": operation, "requestDigest": "sha256:" + hex.EncodeToString(digest[:]),
		"observedAt": time.Now().UTC().Format(time.RFC3339Nano), "outcome": "approved"}
	if data != nil {
		response["data"] = data
	}
	return response
}

func authorityClient(t *testing.T, peer string, handle func([]byte) any) *Client {
	t.Helper()
	return authorityClientWithMode(t, peer, false, handle)
}

func authorityClientWithMode(t *testing.T, peer string, protected bool, handle func([]byte) any) *Client {
	t.Helper()
	return authorityHandlerClient(t, peer, "", ownerPath, protected, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.String() != ownerPath || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" || len(r.TLS.VerifiedChains) == 0 {
			t.Error("incorrectly addressed or authenticated authority request")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(handle(raw)); err != nil {
			t.Error(err)
		}
	}))
}

func authorityHandlerClient(t *testing.T, peer, caller, path string, protected bool, handler http.Handler) *Client {
	t.Helper()
	client, err := New(authorityHandlerConfig(t, peer, caller, path, handler), protected)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func authorityHandlerConfig(t *testing.T, peer, caller, path string, handler http.Handler) ownerhttp.Config {
	t.Helper()
	config := pinnedAuthorityHandlerConfig(t, ownerPeer, caller, path, handler)
	config.PeerURI = peer
	config.PeerSPKISHA256 = [sha256.Size]byte{}
	return config
}

func pinnedAuthorityHandlerConfig(t *testing.T, peer, caller, path string, handler http.Handler) ownerhttp.Config {
	t.Helper()
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca, root, signer := issue(t, &tmpl, nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	serverURI, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	leaf := x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{serverURI}}
	serverCert, serverLeaf, _ := issue(t, &leaf, root, signer)
	leaf.SerialNumber = big.NewInt(3)
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	leaf.IPAddresses, leaf.URIs = nil, nil
	if caller != "" {
		identity, err := url.Parse(caller)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{identity}
	}
	clientCert, clientLeaf, _ := issue(t, &leaf, root, signer)
	clientCert.Leaf = clientLeaf
	clientCert.Certificate = append(clientCert.Certificate, ca.Certificate[0])
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ownerhttp.Config{Origin: server.URL, Path: path, PeerURI: peer,
		PeerSPKISHA256:    sha256.Sum256(serverLeaf.RawSubjectPublicKeyInfo),
		ClientCertificate: clientCert, RootCAs: roots, Timeout: 3 * time.Second, RequestLimit: 1 << 20, ResponseLimit: 1 << 20}
}

func issue(t *testing.T, template, parent *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert, key
}

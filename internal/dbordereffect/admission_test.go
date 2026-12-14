// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

const cnpgFixtureAttemptID = "00000000-0000-4000-8000-000000000045"

func uid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func fixturePeer(t *testing.T, uri string) *tls.ConnectionState {
	t.Helper()
	name, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	encoded, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{certificate},
		VerifiedChains: [][]*x509.Certificate{{certificate}}}
}

func fixtureTarget() CreateTarget {
	return CreateTarget{Kind: "Cluster", Resource: "clusters", Name: "notes-database",
		NamespaceTarget: NamespaceTarget{ClusterID: "prod-database-c1", Namespace: "db-infra", NamespaceUID: uid(1),
			Scope: dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account", ProjectID: "project",
				ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}}}
}

func fixtureBody(target CreateTarget, spec string) []byte {
	return fmt.Appendf(nil, `{"apiVersion":"postgresql.cnpg.io/v1","kind":%q,"metadata":{"namespace":%q,"name":%q},"spec":%s}`,
		target.Kind, target.Namespace, target.Name, spec)
}

func fixtureReview(target CreateTarget, writer WriterIdentity, object []byte, dryRun bool) []byte {
	kind := map[string]string{"group": cnpgGroup, "version": cnpgVersion, "kind": target.Kind}
	resource := map[string]string{"group": cnpgGroup, "version": cnpgVersion, "resource": target.Resource}
	options := map[string]any{"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions"}
	if dryRun {
		options["dryRun"] = []string{"All"}
	} else {
		options["fieldManager"] = "iori-db-create-v1-" + cnpgFixtureAttemptID
		options["fieldValidation"] = "Strict"
	}
	raw, _ := json.Marshal(map[string]any{"apiVersion": reviewVersion, "kind": "AdmissionReview", "request": map[string]any{
		"uid": uid(4), "kind": kind, "requestKind": kind, "resource": resource, "requestResource": resource, "name": target.Name,
		"namespace": target.Namespace, "operation": "CREATE", "userInfo": writer, "dryRun": dryRun, "options": options,
		"object": json.RawMessage(object), "oldObject": nil,
	}})
	return raw
}

type testPorts struct {
	namespace, resolve, sign, consume int
	claim                             CreateClaim
	dispatch                          dborderowner.EffectDispatch
}

func fixtureConfig(t *testing.T, target CreateTarget, body []byte, op dborderowner.EffectOperation) (Config, *tls.ConnectionState, *testPorts) {
	t.Helper()
	fingerprint, err := CreateBodyDigest(target, body)
	if err != nil {
		t.Fatal(err)
	}
	ports := new(testPorts)
	const peerURI = "spiffe://fixture.local/ns/control-plane/sa/kube-apiserver"
	peer := fixturePeer(t, peerURI)
	writer := WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: uid(2)}
	cfg := Config{Namespace: target.NamespaceTarget, Writer: writer, APIServerURI: peerURI,
		APIServerSPKI: sha256.Sum256(peer.PeerCertificates[0].RawSubjectPublicKeyInfo)}
	cfg.VerifyNamespace = func(_ context.Context, got NamespaceTarget) error {
		ports.namespace++
		if got != target.NamespaceTarget {
			t.Fatal("namespace verifier received the wrong lifetime")
		}
		return nil
	}
	cfg.ResolvePlan = func(_ context.Context, got CreateTarget, user WriterIdentity) (CreatePlan, error) {
		ports.resolve++
		if got != target || user != writer {
			t.Fatal("resolver received the wrong native target or writer identity")
		}
		return CreatePlan{Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: target.Scope, RequestID: "notes"}, AttemptID: uid(6), DecisionID: uid(7)},
			Operation: op, Writer: writer, TargetDigest: TargetDigest(target, op), PlanDigest: fingerprint,
			ProviderPlanDigest: "sha256:" + strings.Repeat("a", 64)}, nil
	}
	cfg.SignPermit = func(_ context.Context, claim CreateClaim) (SignedCreatePermit, error) {
		ports.sign++
		intent := claim.Request.Intent
		if claim.Target != target || claim.Request.RequestID != uid(4) || claim.Request.CNPGAttemptID != cnpgFixtureAttemptID || intent.PlanDigest != fingerprint ||
			intent.TargetDigest != TargetDigest(target, op) || intent.Principal != writer.Username ||
			intent.PrincipalUID != writer.UID || intent.ProviderPlanDigest != "sha256:"+strings.Repeat("a", 64) {
			t.Fatal("permit request lost approved native identity or plan binding")
		}
		ports.claim = claim
		return SignedCreatePermit{Permit: dborderowner.EffectPermit{ID: uid(8), RequestID: claim.Request.RequestID, CNPGAttemptID: claim.Request.CNPGAttemptID, Intent: claim.Request.Intent,
			ExpiresAt: time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)}, Proof: []byte("exact-signed-proof")}, nil
	}
	cfg.Consume = func(_ context.Context, claim CreateClaim, permit SignedCreatePermit) (dborderowner.EffectDispatch, error) {
		ports.consume++
		if ports.sign == 0 || claim != ports.claim || string(permit.Proof) != "exact-signed-proof" {
			t.Fatal("journal received a different authorized claim or proof")
		}
		if ports.consume > 1 {
			return dborderowner.EffectDispatch{}, dborderowner.ErrConflict
		}
		ports.dispatch = dborderowner.EffectDispatch{Permit: permit.Permit, RequestID: claim.Request.RequestID,
			ProofDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(permit.Proof)), ConsumedAt: time.Now().UTC().Truncate(time.Microsecond)}
		return ports.dispatch, nil
	}
	return cfg, peer, ports
}

func call(t *testing.T, cfg Config, peer *tls.ConnectionState, review []byte) (*httptest.ResponseRecorder, admissionResponse) {
	t.Helper()
	return callReviewAt(t, cfg, peer, AdmissionPath, review)
}

func callReviewAt(t *testing.T, cfg Config, peer *tls.ConnectionState, uri string, review []byte) (*httptest.ResponseRecorder, admissionResponse) {
	t.Helper()
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, uri, bytes.NewReader(review))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = peer
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	var result reviewResponse
	if response.Code == http.StatusOK {
		if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.APIVersion != reviewVersion || result.Kind != "AdmissionReview" {
			t.Fatal("response is not an AdmissionReview v1")
		}
	}
	return response, result.Response
}

func TestCNPGCreateAcceptsOnlyCanonicalWebhookTimeout(t *testing.T) {
	for _, uri := range []string{AdmissionPath + "?timeout=1s", AdmissionPath + "?timeout=5s", AdmissionPath + "?timeout=30s"} {
		target := fixtureTarget()
		body := fixtureBody(target, `{"instances":1}`)
		cfg, peer, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
		response, allowed := callReviewAt(t, cfg, peer, uri, fixtureReview(target, cfg.Writer, body, false))
		if response.Code != http.StatusOK || !allowed.Allowed || len(allowed.AuditAnnotations) != 2 || ports.consume != 1 {
			t.Fatalf("canonical webhook URL %q failed real admission", uri)
		}
	}
	for _, uri := range []string{
		"/validate%2dcnpg-create?timeout=5s", AdmissionPath + "/?timeout=5s", AdmissionPath + "?",
		AdmissionPath + "?timeout=0s", AdmissionPath + "?timeout=31s", AdmissionPath + "?timeout=2500ms",
		AdmissionPath + "?timeout=5000ms", AdmissionPath + "?timeout=05s", AdmissionPath + "?timeout=5%73",
		AdmissionPath + "?timeout=5s&timeout=5s", AdmissionPath + "?timeout=5s&other=1", AdmissionPath + "?other=5s",
	} {
		target := fixtureTarget()
		body := fixtureBody(target, `{"instances":1}`)
		cfg, peer, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
		response, _ := callReviewAt(t, cfg, peer, uri, fixtureReview(target, cfg.Writer, body, false))
		if response.Code != http.StatusNotFound || ports.namespace != 0 || ports.resolve != 0 || ports.sign != 0 || ports.consume != 0 {
			t.Fatalf("unexpected webhook URL %q reached admission", uri)
		}
	}
}

func TestCNPGCreateSpendBindsAuditToNativeUIDAndProof(t *testing.T) {
	target := fixtureTarget()
	object := fixtureBody(target, `{"instances":1}`)
	cfg, peer, ports := fixtureConfig(t, target, object, dborderowner.CreateCluster)
	review := fixtureReview(target, cfg.Writer, object, false)
	response, allowed := call(t, cfg, peer, review)
	digest, err := ConsumptionAuditValue(ports.claim, ports.dispatch)
	if err != nil || !allowed.Allowed || allowed.UID != uid(4) || allowed.Status != nil || len(allowed.AuditAnnotations) != 2 ||
		allowed.AuditAnnotations[AuditAnnotationKey] != digest || allowed.AuditAnnotations[AuditAnnotationKeyForRequest(uid(4))] != digest ||
		strings.Contains(response.Body.String(), "exact-signed-proof") || ports.consume != 1 {
		t.Fatalf("admission did not attest the exact confirmed native dispatch: %v", err)
	}
	other := ports.dispatch
	other.RequestID = uid(14)
	if _, err := ConsumptionAuditValue(ports.claim, other); err == nil {
		t.Fatal("a different AdmissionReview UID produced audit evidence")
	}
	other = ports.dispatch
	other.Permit.CNPGAttemptID = uid(14)
	if _, err := ConsumptionAuditValue(ports.claim, other); err == nil {
		t.Fatal("a different writer-attempt ID produced audit evidence")
	}
	otherClaim := ports.claim
	otherClaim.Request.CNPGAttemptID = other.Permit.CNPGAttemptID
	withOtherAttempt, err := ConsumptionAuditValue(otherClaim, other)
	if err != nil || withOtherAttempt == digest {
		t.Fatal("writer-attempt ID did not affect the audit fingerprint")
	}
	other = ports.dispatch
	other.ProofDigest = "sha256:" + strings.Repeat("b", 64)
	changed, err := ConsumptionAuditValue(ports.claim, other)
	if err != nil || changed == digest {
		t.Fatal("consumption proof did not affect audit fingerprint")
	}
	_, replay := call(t, cfg, peer, review)
	if replay.Allowed || replay.UID != uid(4) || len(replay.AuditAnnotations) != 0 || ports.consume != 2 {
		t.Fatal("replayed dispatch was allowed despite durable conflict")
	}
}

func TestCNPGCreateDryRunChecksPlanWithoutSpending(t *testing.T) {
	for _, tc := range []struct {
		kind, resource string
		operation      dborderowner.EffectOperation
	}{
		{"Cluster", "clusters", dborderowner.CreateCluster}, {"Database", "databases", dborderowner.CreateDatabase},
		{"DatabaseRole", "databaseroles", dborderowner.CreateMigrationRole}, {"DatabaseRole", "databaseroles", dborderowner.CreateRuntimeRole},
	} {
		t.Run(string(tc.operation), func(t *testing.T) {
			target := fixtureTarget()
			target.Kind, target.Resource = tc.kind, tc.resource
			object := fixtureBody(target, `{"name":"application"}`)
			cfg, peer, ports := fixtureConfig(t, target, object, tc.operation)
			_, result := call(t, cfg, peer, fixtureReview(target, cfg.Writer, object, true))
			if !result.Allowed || len(result.AuditAnnotations) != 0 || ports.namespace != 1 || ports.resolve != 1 || ports.sign != 0 || ports.consume != 0 {
				t.Fatal("dry-run bypassed verification or spent a permit")
			}
			implicit := bytes.Replace(fixtureReview(target, cfg.Writer, object, true), []byte(`,"dryRun":["All"]`), nil, 1)
			_, denied := call(t, cfg, peer, implicit)
			if denied.Allowed || denied.Status == nil || ports.namespace != 1 || ports.resolve != 1 || ports.sign != 0 || ports.consume != 0 {
				t.Fatal("dry-run without explicit forwarded options reached authority")
			}
		})
	}
}

func TestCNPGCreateRejectsMalformedAndOutOfScopeReviews(t *testing.T) {
	for _, tc := range []struct {
		name, old, replacement string
		httpCode               int
	}{
		{"forged writer username", "effect-writer", "other-writer", 200},
		{"recreated writer UID", uid(2), uid(12), 200},
		{"missing writer UID", `,"uid":"` + uid(2) + `"`, "", 200},
		{"case folded writer UID", `,"uid":"` + uid(2) + `"`, `,"UID":"` + uid(2) + `"`, 200},
		{"implicit dry-run", `"dryRun":false,`, "", 200},
		{"missing field manager", `"fieldManager":"iori-db-create-v1-` + cnpgFixtureAttemptID + `",`, "", 200},
		{"arbitrary field manager", "iori-db-create-v1-" + cnpgFixtureAttemptID, "provider", 200},
		{"noncanonical writer-attempt ID", cnpgFixtureAttemptID, "00000000-0000-4000-8000-0000000000AF", 200},
		{"duplicate field manager", `"fieldManager":`, `"fieldManager":"other","fieldManager":`, 400},
		{"unknown field validation", `"fieldValidation":"Strict"`, `"fieldValidation":"Warn"`, 200},
		{"converted request kind", `"requestKind":{"group":"postgresql.cnpg.io"`, `"requestKind":{"group":"another.group"`, 200},
		{"wrong object namespace", `"metadata":{"namespace":"db-infra"`, `"metadata":{"namespace":"another-ns"`, 200},
		{"non-CREATE", `"operation":"CREATE"`, `"operation":"UPDATE"`, 200},
		{"wrong native resource", `"resource":"clusters"`, `"resource":"databaseroles"`, 200},
		{"nonempty old object", `"oldObject":null`, `"oldObject":{"metadata":{}}`, 200},
		{"extra review response", `"kind":"AdmissionReview"`, `"kind":"AdmissionReview","response":null`, 400},
		{"duplicate number", `"instances":1`, `"instances":1,"instances":1`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := fixtureTarget()
			object := fixtureBody(target, `{"instances":1}`)
			cfg, peer, ports := fixtureConfig(t, target, object, dborderowner.CreateCluster)
			review := fixtureReview(target, cfg.Writer, object, false)
			if !bytes.Contains(review, []byte(tc.old)) {
				t.Fatal("fixture anchor missing")
			}
			review = bytes.Replace(review, []byte(tc.old), []byte(tc.replacement), 1)
			response, result := call(t, cfg, peer, review)
			if response.Code != tc.httpCode || result.Allowed || len(result.AuditAnnotations) != 0 || ports.namespace != 0 ||
				ports.resolve != 0 || ports.sign != 0 || ports.consume != 0 {
				t.Fatal("invalid request reached a policy port or received approval")
			}
		})
	}
}

func TestCNPGCreateFailsClosedAtEveryAuthorityBoundary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		alter   func(*Config, *tls.ConnectionState)
		http    int
		sign    int
		consume int
	}{
		{"unverified apiserver", func(_ *Config, peer *tls.ConnectionState) { peer.VerifiedChains = nil }, 403, 0, 0},
		{"foreign apiserver key", func(cfg *Config, _ *tls.ConnectionState) { cfg.APIServerSPKI[0] ^= 1 }, 403, 0, 0},
		{"inactive namespace", func(cfg *Config, _ *tls.ConnectionState) {
			cfg.VerifyNamespace = func(context.Context, NamespaceTarget) error { return dborderowner.ErrDenied }
		}, 200, 0, 0},
		{"stale plan authority", func(cfg *Config, _ *tls.ConnectionState) {
			cfg.ResolvePlan = func(context.Context, CreateTarget, WriterIdentity) (CreatePlan, error) {
				return CreatePlan{}, dborderowner.ErrUnavailable
			}
		}, 200, 0, 0},
		{"foreign plan digest", func(cfg *Config, _ *tls.ConnectionState) {
			resolve := cfg.ResolvePlan
			cfg.ResolvePlan = func(ctx context.Context, target CreateTarget, writer WriterIdentity) (CreatePlan, error) {
				plan, err := resolve(ctx, target, writer)
				plan.PlanDigest = "sha256:" + strings.Repeat("b", 64)
				return plan, err
			}
		}, 200, 0, 0},
		{"wrong signed operation", func(cfg *Config, _ *tls.ConnectionState) {
			sign := cfg.SignPermit
			cfg.SignPermit = func(ctx context.Context, claim CreateClaim) (SignedCreatePermit, error) {
				permit, err := sign(ctx, claim)
				permit.Permit.Intent.Operation = dborderowner.CreateBinding
				return permit, err
			}
		}, 200, 1, 0},
		{"wrong signed writer attempt", func(cfg *Config, _ *tls.ConnectionState) {
			sign := cfg.SignPermit
			cfg.SignPermit = func(ctx context.Context, claim CreateClaim) (SignedCreatePermit, error) {
				permit, err := sign(ctx, claim)
				permit.Permit.CNPGAttemptID = uid(20)
				return permit, err
			}
		}, 200, 1, 0},
		{"different journal writer attempt", func(cfg *Config, _ *tls.ConnectionState) {
			consume := cfg.Consume
			cfg.Consume = func(ctx context.Context, claim CreateClaim, permit SignedCreatePermit) (dborderowner.EffectDispatch, error) {
				dispatch, err := consume(ctx, claim, permit)
				dispatch.Permit.CNPGAttemptID = uid(20)
				return dispatch, err
			}
		}, 200, 1, 1},
		{"unavailable journal", func(cfg *Config, _ *tls.ConnectionState) {
			consume := cfg.Consume
			cfg.Consume = func(ctx context.Context, claim CreateClaim, permit SignedCreatePermit) (dborderowner.EffectDispatch, error) {
				_, _ = consume(ctx, claim, permit)
				return dborderowner.EffectDispatch{}, dborderowner.ErrUnavailable
			}
		}, 200, 1, 1},
		{"different consumption proof", func(cfg *Config, _ *tls.ConnectionState) {
			consume := cfg.Consume
			cfg.Consume = func(ctx context.Context, claim CreateClaim, permit SignedCreatePermit) (dborderowner.EffectDispatch, error) {
				dispatch, err := consume(ctx, claim, permit)
				dispatch.ProofDigest = "sha256:" + strings.Repeat("c", 64)
				return dispatch, err
			}
		}, 200, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := fixtureTarget()
			body := fixtureBody(target, `{"instances":1}`)
			cfg, peer, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
			tc.alter(&cfg, peer)
			response, result := call(t, cfg, peer, fixtureReview(target, cfg.Writer, body, false))
			if response.Code != tc.http || result.Allowed || len(result.AuditAnnotations) != 0 ||
				ports.sign != tc.sign || ports.consume != tc.consume || (tc.http == 200 && result.Status == nil) {
				t.Fatal("untrusted boundary result gained native CREATE approval")
			}
		})
	}
}

func TestCNPGCreateBodyDigestRetainsActingFieldsAndExactNumbers(t *testing.T) {
	target := fixtureTarget()
	baseline := fixtureBody(target, `{"limit":9007199254740993,"zone":["a","b"]}`)
	digest, err := CreateBodyDigest(target, baseline)
	if err != nil {
		t.Fatal(err)
	}
	bookkeeping := bytes.ReplaceAll(baseline, []byte(`"metadata":{`), []byte(`"status":{},"metadata":{"uid":"`+uid(20)+`","generation":1,"resourceVersion":"0","managedFields":[],"creationTimestamp":"2026-12-11T00:00:00Z",`))
	got, err := CreateBodyDigest(target, bookkeeping)
	if err != nil || got != digest {
		t.Fatal("Kubernetes-assigned bookkeeping altered the operation fingerprint")
	}
	for _, edited := range [][]byte{
		bytes.ReplaceAll(baseline, []byte(`9007199254740993`), []byte(`9007199254740992`)),
		bytes.ReplaceAll(baseline, []byte(`["a","b"]`), []byte(`["b","a"]`)),
		bytes.ReplaceAll(baseline, []byte(`"metadata":{`), []byte(`"metadata":{"annotations":{"operator-action":"other"},`)),
	} {
		got, err := CreateBodyDigest(target, edited)
		if err != nil || got == digest {
			t.Fatal("different operation body had the same fingerprint")
		}
	}
}

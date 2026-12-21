// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGWriterGuardConfirmsOnlyFencedLiveRevision(t *testing.T) {
	f := newCNPGWriterGuardFixture(t)
	guard, err := NewCNPGWriterGuard(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer)
	if err != nil || !until.Equal(f.lease.ValidUntil.Add(-cnpgAuditClockSkew)) || guard.APIServer() != f.cfg.APIServer || f.reads != 1 {
		t.Fatalf("guard failed to bind the live installed revision and operational deadline: %v, %v", until, err)
	}
	updated := jsonObject(f.object)
	updated["metadata"].(map[string]any)["resourceVersion"] = "503"
	f.object = f.encode(updated)
	if until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err == nil || !until.IsZero() || f.reads != 2 {
		t.Fatalf("guard returned a deadline after revision drift: %v, %v", until, err)
	}
}

func TestCNPGWriterGuardLeaseFileVerifiesEveryArtifact(t *testing.T) {
	f := newCNPGWriterGuardFixture(t)
	plan, _, _, _ := cnpgOrderPlanFixture(t)
	path := filepath.Join(plan.ApprovedDirectory, "writer-lease.json")
	signed, err := f.readLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeCNPGWriterGuardLease(signed)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.ReadLease, err = NewCNPGWriterGuardLeaseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := NewCNPGWriterGuard(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err != nil || until.IsZero() {
		t.Fatalf("valid signed source did not load: %v", err)
	}
	signed.Lease.ValidUntil = signed.Lease.ValidUntil.Add(time.Second)
	raw, err = EncodeCNPGWriterGuardLease(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err == nil || !until.IsZero() || f.reads != 1 {
		t.Fatalf("edited artifact produced a fresh guard confirmation: %v, %v", until, err)
	}
}

func TestCNPGWriterGuardRejectsUnfencedOrUncorrelatedProbe(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(*cnpgWriterGuardFixture)
	}{
		{"point read without fence", func(f *cnpgWriterGuardFixture) { f.lease.Mechanism = "live-vwc-read" }},
		{"foreign authority", func(f *cnpgWriterGuardFixture) { f.lease.APIServer.UID = uid(802) }},
		{"recreated namespace", func(f *cnpgWriterGuardFixture) { f.lease.Namespace.NamespaceUID = uid(803) }},
		{"different writer UID", func(f *cnpgWriterGuardFixture) { f.lease.Writer.UID = uid(804) }},
		{"lease expired within skew", func(f *cnpgWriterGuardFixture) { f.lease.ValidUntil = time.Now().Add(time.Second) }},
		{"unbounded deadline", func(f *cnpgWriterGuardFixture) { f.lease.ValidUntil = time.Now().Add(3 * time.Minute) }},
		{"probe predates active fence", func(f *cnpgWriterGuardFixture) { f.lease.ActiveSince = f.lease.Probes[0].FinishedAt }},
		{"just a Cluster denial", func(f *cnpgWriterGuardFixture) { clear(f.lease.Probes[1:]) }},
		{"missing DatabaseRole audit", func(f *cnpgWriterGuardFixture) { f.lease.Probes[2].Audit = nil }},
		{"duplicated type", func(f *cnpgWriterGuardFixture) {
			probe, duplicate := &f.lease.Probes[2], f.lease.Probes[1]
			probe.Target.Kind, probe.Target.Resource = duplicate.Target.Kind, duplicate.Target.Resource
			probe.RequestURI = CNPGWriterGuardProbeRequestURI(probe.Target, probe.Nonce)
			probe.Request = fixtureBody(probe.Target, `{"instance":"synthetic"}`)
			event := jsonObject(probe.Audit)
			event["objectRef"].(map[string]any)["resource"] = probe.Target.Resource
			event["requestURI"], event["requestObject"] = probe.RequestURI, json.RawMessage(probe.Request)
			probe.Audit = f.encode(event)
		}},
		{"reused native audit ID", func(f *cnpgWriterGuardFixture) {
			probe := &f.lease.Probes[2]
			probe.AuditID = f.lease.Probes[0].AuditID
			event := jsonObject(probe.Audit)
			event["auditID"] = probe.AuditID
			probe.Audit = f.encode(event)
		}},
		{"overlapping request intervals", func(f *cnpgWriterGuardFixture) {
			probe := &f.lease.Probes[1]
			probe.StartedAt = f.lease.Probes[0].StartedAt
			event := jsonObject(probe.Audit)
			event["requestReceivedTimestamp"] = probe.StartedAt
			probe.Audit = f.encode(event)
		}},
		{"missing audit", func(f *cnpgWriterGuardFixture) { f.lease.Probes[0].Audit = nil }},
		{"wrong native audit ID", func(f *cnpgWriterGuardFixture) { f.lease.Probes[0].AuditID = uid(805) }},
		{"missing dry-run", func(f *cnpgWriterGuardFixture) {
			f.lease.Probes[0].RequestURI = strings.Replace(f.lease.Probes[0].RequestURI, "dryRun=All&", "", 1)
		}},
		{"impersonated probe", func(f *cnpgWriterGuardFixture) {
			f.amendAudit(func(e map[string]any) { e["impersonatedUser"] = e["user"] })
		}},
		{"truncated audit", func(f *cnpgWriterGuardFixture) {
			f.amendAudit(func(e map[string]any) { delete(e, "responseObject") })
		}},
		{"foreign denying webhook", func(f *cnpgWriterGuardFixture) {
			f.lease.Probes[0].Response = []byte(strings.ReplaceAll(string(f.lease.Probes[0].Response), f.cfg.WebhookName, "other.example"))
			f.lease.Probes[0].Audit = []byte(strings.ReplaceAll(string(f.lease.Probes[0].Audit), f.cfg.WebhookName, "other.example"))
		}},
		{"stale audit event", func(f *cnpgWriterGuardFixture) {
			f.amendAudit(func(e map[string]any) { e["requestReceivedTimestamp"] = time.Now().Add(-time.Hour) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGWriterGuardFixture(t)
			tc.amend(f)
			guard, err := NewCNPGWriterGuard(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err == nil || !until.IsZero() || f.reads != 0 {
				t.Fatalf("unfenced or mismatched evidence reached the current VWC source: %v, %v", until, err)
			}
		})
	}
}

func TestCNPGWriterGuardRejectsWebhookCoverageDrift(t *testing.T) {
	for _, tc := range []struct {
		name  string
		amend func(map[string]any)
	}{
		{"failurePolicy Ignore", func(hook map[string]any) { hook["failurePolicy"] = "Ignore" }},
		{"object selector isolates probe", func(hook map[string]any) {
			hook["objectSelector"] = map[string]any{"matchLabels": map[string]string{"writer": "probe"}}
		}},
		{"unscoped namespace selector", func(hook map[string]any) { delete(hook, "namespaceSelector") }},
		{"namespace selector on mutable label", func(hook map[string]any) {
			hook["namespaceSelector"] = map[string]any{"matchLabels": map[string]string{"guard": "on"}}
		}},
		{"different namespace", func(hook map[string]any) {
			hook["namespaceSelector"] = map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": "foreign"}}
		}},
		{"missing CNPG kind", func(hook map[string]any) {
			hook["rules"].([]any)[0].(map[string]any)["resources"] = []string{"clusters", "databases"}
		}},
		{"subresource wildcard replaces root", func(hook map[string]any) {
			hook["rules"].([]any)[0].(map[string]any)["resources"] = []string{"clusters/*", "databases", "databaseroles"}
		}},
		{"arbitrary exception", func(hook map[string]any) {
			hook["matchConditions"].([]any)[0].(map[string]any)["expression"] = "false"
		}},
		{"webhook service drift", func(hook map[string]any) {
			hook["clientConfig"].(map[string]any)["service"].(map[string]any)["name"] = "unrelated"
		}},
		{"invalid trust", func(hook map[string]any) { hook["clientConfig"].(map[string]any)["caBundle"] = "ZmFrZQ==" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGWriterGuardFixture(t)
			drift := jsonObject(f.object)
			tc.amend(drift["webhooks"].([]any)[0].(map[string]any))
			f.object = f.encode(drift)
			f.bindRevision()
			guard, err := NewCNPGWriterGuard(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if until, err := guard.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err == nil || !until.IsZero() || f.reads != 1 {
				t.Fatalf("an operator signature alone authorized unsafe admission coverage: %v, %v", until, err)
			}
		})
	}
}

func TestCNPGWriterGuardBindsNativeWriter(t *testing.T) {
	f := newCNPGWriterGuardFixture(t)
	guard, err := NewCNPGWriterGuard(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	writer := CNPGCreateClientConfig{Origin: f.cfg.APIServer.Origin, ServerSPKISHA256: f.cfg.APIServer.SPKISHA256,
		Namespace: f.cfg.Namespace, Writer: f.cfg.Writer}
	if !guard.CoversWriter(writer, f.cfg.WebhookName) {
		t.Fatal("guard rejected its enrolled native writer")
	}
	if guard.CoversWriter(writer, "different.iori.test") {
		t.Fatal("guard accepted a different observer webhook")
	}
	for _, change := range []func(*CNPGCreateClientConfig){
		func(w *CNPGCreateClientConfig) { w.Origin = "https://other.iori.test" },
		func(w *CNPGCreateClientConfig) { w.ServerSPKISHA256[0] ^= 1 },
		func(w *CNPGCreateClientConfig) { w.Namespace.NamespaceUID = uid(901) },
		func(w *CNPGCreateClientConfig) { w.Writer.UID = uid(902) },
	} {
		drift := writer
		change(&drift)
		if guard.CoversWriter(drift, f.cfg.WebhookName) {
			t.Fatal("guard accepted a different writer or Kubernetes endpoint")
		}
	}
}

func TestCNPGWriterGuardVWCReaderPinsAuthorityAndRequiresCompleteInventory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		variant  string
		wantRead bool
		wantCall int32
	}{
		{"complete inventory", "", true, 1},
		{"uncovered continuation", "continue", false, 1},
		{"duplicate hook across configurations", "duplicate", false, 1},
		{"duplicate destination under a different name", "same-destination", false, 1},
		{"independent webhook destination", "other-destination", true, 1},
		{"untrusted serving key", "key", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGWriterGuardFixture(t)
			item := jsonObject(f.object)
			delete(item, "apiVersion")
			delete(item, "kind")
			metadata := map[string]any{"resourceVersion": "900"}
			items := []any{item}
			switch tc.variant {
			case "continue":
				metadata["continue"] = "more"
			case "duplicate":
				items = append(items, map[string]any{"metadata": map[string]string{"name": "other"}, "webhooks": item["webhooks"]})
			case "same-destination", "other-destination":
				other := jsonObject(f.object)["webhooks"].([]any)[0].(map[string]any)
				other["name"] = "other.iori.test"
				service := other["clientConfig"].(map[string]any)["service"].(map[string]any)
				delete(service, "port")
				if tc.variant == "other-destination" {
					service["name"] = "another-service"
				}
				items = append(items, map[string]any{"metadata": map[string]string{"name": "other"}, "webhooks": []any{other}})
			}
			inventory := f.encode(map[string]any{"apiVersion": cnpgVWCVersion, "kind": "ValidatingWebhookConfigurationList",
				"metadata": metadata, "items": items})
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != cnpgWriterGuardVWCPath || r.Header.Get("Authorization") != "Bearer inventory-only" {
					t.Error("reader used an unapproved Kubernetes route or credential")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(inventory)
			}))
			defer server.Close()
			apiServer := CNPGWriterGuardAPIServer{Origin: server.URL, UID: f.cfg.APIServer.UID,
				SPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)}
			if tc.variant == "key" {
				apiServer.SPKISHA256[0] ^= 1
			}
			query := CNPGWriterGuardVWCQuery{APIServer: apiServer, Name: f.cfg.VWCName, WebhookName: f.cfg.WebhookName}
			reader, err := NewCNPGWriterGuardVWCReader(CNPGWriterGuardVWCReaderConfig{Query: query, Timeout: time.Second,
				CAFile: cnpgCreateClientTestCA(t, server.Certificate()), Credentials: func(_ context.Context, got CNPGWriterGuardAPIServer) (string, error) {
					if got != apiServer {
						t.Fatal("credential sent to a different authority")
					}
					return "inventory-only", nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader(t.Context(), query)
			if (err == nil) != tc.wantRead || hits.Load() != tc.wantCall {
				t.Fatalf("inventory read returned %v after %d requests", err, hits.Load())
			}
			if tc.wantRead {
				revision, err := CNPGWriterGuardVWCRevision(got.Object)
				if err != nil || revision != f.lease.Revision || !got.UniqueWebhookName || got.APIServer != apiServer || got.MeasuredAt.IsZero() {
					t.Fatalf("inventory did not select the exact normalized VWC: %v", err)
				}
			}
		})
	}
}

type cnpgWriterGuardFixture struct {
	t      *testing.T
	cfg    CNPGWriterGuardConfig
	key    ed25519.PrivateKey
	lease  CNPGWriterGuardLease
	object []byte
	reads  int
}

func newCNPGWriterGuardFixture(t *testing.T) *cnpgWriterGuardFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := fixturePeer(t, "spiffe://fixture.local/ns/control-plane/sa/api").PeerCertificates[0]
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	target := fixtureTarget()
	now := time.Now().UTC()
	f := &cnpgWriterGuardFixture{t: t, key: key}
	f.cfg = CNPGWriterGuardConfig{Namespace: target.NamespaceTarget, VWCName: "iori-cnpg-live", WebhookName: "create.iori.test",
		Writer:         WriterIdentity{Username: "system:serviceaccount:db-infra:writer", UID: uid(811)},
		APIServer:      CNPGWriterGuardAPIServer{Origin: "https://kube-api.iori.test", UID: uid(812), SPKISHA256: sha256.Sum256(certificate.RawSubjectPublicKeyInfo)},
		Qualifier:      WriterIdentity{Username: "system:serviceaccount:db-infra:qualifier", UID: uid(813)},
		Endpoint:       CNPGWriterGuardWebhookEndpoint{ServiceNamespace: "db-infra", ServiceName: "admission", ServicePort: 443, CABundleSHA256: sha256.Sum256(ca)},
		LeasePublicKey: pub, Timeout: 2 * time.Second, ReadLease: f.readLease, ReadVWC: f.readVWC}
	guard, _, _ := strings.Cut(cnpgQualificationGuardMarker(f.cfg.Namespace.NamespaceUID, f.cfg.Qualifier.UID), "/")
	f.object = f.encode(map[string]any{"apiVersion": cnpgVWCVersion, "kind": "ValidatingWebhookConfiguration",
		"metadata": map[string]any{"name": f.cfg.VWCName, "uid": uid(814), "generation": 4, "resourceVersion": "502", "creationTimestamp": now.Add(-time.Hour)},
		"webhooks": []any{map[string]any{"name": f.cfg.WebhookName, "failurePolicy": "Fail", "matchPolicy": "Exact", "sideEffects": "NoneOnDryRun",
			"admissionReviewVersions": []string{"v1"}, "timeoutSeconds": 5,
			"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": f.cfg.Namespace.Namespace}},
			"clientConfig": map[string]any{"service": map[string]any{"name": "admission", "namespace": "db-infra", "path": AdmissionPath, "port": 443},
				"caBundle": base64.StdEncoding.EncodeToString(ca)},
			"rules": []any{map[string]any{"operations": []string{"CREATE"}, "apiGroups": []string{cnpgGroup}, "apiVersions": []string{cnpgVersion},
				"scope": "Namespaced", "resources": []string{"clusters", "databases", "databaseroles"}}},
			"matchConditions": []any{map[string]any{"name": strings.TrimPrefix(guard, "iori-cnpg-"),
				"expression": cnpgWriterGuardQualificationCondition(f.cfg.Namespace.Namespace, f.cfg.Qualifier)}},
		}},
	})
	f.lease = CNPGWriterGuardLease{Mechanism: CNPGWriterGuardOperationalFence, ID: uid(815), Namespace: f.cfg.Namespace, Writer: f.cfg.Writer,
		APIServer: f.cfg.APIServer, WebhookName: f.cfg.WebhookName, ActiveSince: now.Add(-time.Minute), IssuedAt: now, ValidUntil: now.Add(time.Minute)}
	f.bindRevision()
	for i, kind := range cnpgWriterGuardProbeKinds {
		probe := CNPGWriterGuardProbe{Target: target, Nonce: uid(816 + i*2), AuditID: uid(817 + i*2), HTTPStatus: http.StatusForbidden,
			StartedAt: now.Add(time.Duration(-6+i*2) * time.Second)}
		probe.FinishedAt = probe.StartedAt.Add(time.Second)
		probe.Target.Kind, probe.Target.Resource, probe.Target.Name = kind, cnpgResource(kind), cnpgWriterGuardProbeName(probe.Nonce)
		probe.Request = fixtureBody(probe.Target, `{"instance":"synthetic"}`)
		probe.RequestURI = CNPGWriterGuardProbeRequestURI(probe.Target, probe.Nonce)
		denial := map[string]any{"status": "Failure", "code": 403, "reason": "Forbidden",
			"message": `admission webhook "create.iori.test" denied the request: CNPG CREATE was not authorized`}
		probe.Response = f.encode(map[string]any{"apiVersion": "v1", "kind": "Status", "status": denial["status"], "code": denial["code"],
			"reason": denial["reason"], "message": denial["message"]})
		probe.Audit = f.encode(map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "Event", "stage": "ResponseComplete", "level": "RequestResponse",
			"verb": "create", "auditID": probe.AuditID, "requestURI": probe.RequestURI, "requestReceivedTimestamp": probe.StartedAt, "stageTimestamp": probe.FinishedAt,
			"user": map[string]string{"username": f.cfg.Writer.Username, "uid": f.cfg.Writer.UID}, "responseStatus": denial,
			"objectRef":     map[string]string{"namespace": probe.Target.Namespace, "name": probe.Target.Name, "resource": probe.Target.Resource, "apiGroup": cnpgGroup, "apiVersion": cnpgVersion},
			"requestObject": json.RawMessage(probe.Request), "responseObject": json.RawMessage(probe.Response)})
		f.lease.Probes[i] = probe
	}
	return f
}

func (f *cnpgWriterGuardFixture) bindRevision() {
	f.t.Helper()
	revision, err := CNPGWriterGuardVWCRevision(f.object)
	if err != nil {
		f.t.Fatal(err)
	}
	f.lease.Revision = revision
}

func (f *cnpgWriterGuardFixture) readLease(context.Context) (CNPGSignedWriterGuardLease, error) {
	message, err := CNPGWriterGuardLeaseProofBody(f.lease)
	if err != nil {
		return CNPGSignedWriterGuardLease{}, err
	}
	return CNPGSignedWriterGuardLease{Lease: f.lease, Signature: ed25519.Sign(f.key, message)}, nil
}

func (f *cnpgWriterGuardFixture) readVWC(_ context.Context, query CNPGWriterGuardVWCQuery) (CNPGWriterGuardVWCRead, error) {
	f.reads++
	if query.APIServer != f.cfg.APIServer || query.Name != f.cfg.VWCName || query.WebhookName != f.cfg.WebhookName {
		return CNPGWriterGuardVWCRead{}, dborderowner.ErrUnavailable
	}
	return CNPGWriterGuardVWCRead{APIServer: query.APIServer, Object: f.object, MeasuredAt: time.Now(), UniqueWebhookName: true}, nil
}

func (f *cnpgWriterGuardFixture) amendAudit(amend func(map[string]any)) {
	event := jsonObject(f.lease.Probes[0].Audit)
	amend(event)
	f.lease.Probes[0].Audit = f.encode(event)
}

func (f *cnpgWriterGuardFixture) encode(object any) []byte {
	f.t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func TestCNPGWriterGuardLiveWitnessLimitsTheEntireWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCNPGWriterGuardFixture(t)
		deadline := time.Now().Add(time.Second)
		signed, err := f.readLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signed.WithLiveWitness(time.Time{}); err == nil {
			t.Fatal("a live read requires a fresh witness")
		}
		live, err := signed.WithLiveWitness(deadline)
		if err != nil {
			t.Fatal(err)
		}
		plain, _ := json.Marshal(signed)
		bound, _ := json.Marshal(live)
		if string(plain) != string(bound) {
			t.Fatal("a transient deadline entered the signed wire artifact")
		}
		f.cfg.ReadLease = func(context.Context) (CNPGSignedWriterGuardLease, error) {
			return live.WithLiveWitness(deadline.Add(time.Minute))
		}
		slow := false
		f.cfg.ReadVWC = func(ctx context.Context, q CNPGWriterGuardVWCQuery) (CNPGWriterGuardVWCRead, error) {
			if d, ok := ctx.Deadline(); !ok || !d.Equal(deadline) {
				t.Fatal("witness did not bound the current VWC read")
			}
			if slow {
				time.Sleep(1100 * time.Millisecond)
			}
			return f.readVWC(ctx, q)
		}
		g, err := NewCNPGWriterGuard(f.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if until, err := g.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err != nil || !until.Equal(deadline) {
			t.Fatalf("protected write outlived its witness: %v %v", until, err)
		}
		slow = true
		if until, err := g.Confirm(t.Context(), f.cfg.Namespace, f.cfg.Writer); err == nil || !until.IsZero() {
			t.Fatal("VWC read finished after the witness expired")
		}
	})
}

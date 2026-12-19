// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestCNPGWriterGuardCollectorCertifiesEveryNativeDenial(t *testing.T) {
	f := newCNPGWriterGuardCollectorFixture(t)
	signed, err := f.collect()
	if err != nil || f.requests.Load() != 3 || f.auditReads != 3 || len(f.challenges) != 2 || f.challenges[0] == f.challenges[1] || f.guard.reads != 2 || f.namespaceReads != 2 {
		t.Fatalf("incomplete protected collection: %v, HTTP=%d, audit=%d, fence=%v, VWC=%d, namespace=%d", err, f.requests.Load(),
			f.auditReads, f.challenges, f.guard.reads, f.namespaceReads)
	}
	if signed.Lease.ID != f.guard.lease.ID || signed.Lease.Revision != f.guard.lease.Revision || signed.Lease.ValidUntil.After(f.guard.lease.ValidUntil) {
		t.Fatal("signed lease lost the fence identity or VWC revision")
	}
	for i, probe := range signed.Lease.Probes {
		if !bytes.Equal(probe.Request, f.httpRequests[i].Load().body) || probe.Target.Kind != cnpgWriterGuardProbeKinds[i] {
			t.Fatal("signed lease lost a native probe")
		}
		if i > 0 {
			spec := jsonObject(probe.Request)["spec"].(map[string]any)
			if spec["cluster"].(map[string]any)["name"] != signed.Lease.Probes[0].Target.Name {
				t.Fatal("sentinel database or role refers to a cluster outside the probes")
			}
		}
	}
	raw, err := EncodeCNPGWriterGuardLease(signed)
	if err != nil {
		t.Fatal(err)
	}
	var artifact CNPGSignedWriterGuardLease
	if !jwsv1.DecodeCanonical(raw, &artifact) {
		t.Fatal("signed collector output does not match the installed lease file format")
	}
	config := f.guard.cfg
	config.ReadLease = func(context.Context) (CNPGSignedWriterGuardLease, error) { return artifact, nil }
	guard, err := NewCNPGWriterGuard(config)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := guard.Confirm(t.Context(), config.Namespace, config.Writer); err != nil || !until.Equal(signed.Lease.ValidUntil.Add(-cnpgAuditClockSkew)) {
		t.Fatalf("installed native guard refused the collected artifact: %v, %v", until, err)
	}
}

func TestCNPGWriterGuardConfirmsInstallationBeforeAssignment(t *testing.T) {
	f := newCNPGWriterGuardCollectorFixture(t)
	tenant, writer := f.cfg.Namespace, f.cfg.Writer
	tenant.Namespace, writer.Username = cnpgInfrastructureNamespace, cnpgInstallationWriter
	target := CNPGWriterGuardTarget(tenant, writer)
	if target.Scope != (dborderowner.Scope{InstallationID: tenant.Scope.InstallationID}) {
		t.Fatal("the installation probe still requires a tenant")
	}
	f.cfg.Namespace, f.cfg.Writer, f.cfg.Qualifier = target, writer, WriterIdentity{}
	foreignWriter := f.cfg
	foreignWriter.Writer.Username = "system:serviceaccount:prt-cnpg:other"
	foreignWriter.Profile.Namespace, foreignWriter.Profile.Writer = target, foreignWriter.Writer
	if _, err := NewCNPGWriterGuardCollector(foreignWriter); err != dborderowner.ErrInvalid {
		t.Fatalf("an unrelated writer acquired an installation-wide guard: %v", err)
	}
	f.cfg.Profile.Namespace, f.cfg.Profile.Writer = target, writer
	if _, err := CNPGOrderPlanProfileDigest(f.cfg.Profile); err != dborderowner.ErrInvalid {
		t.Fatalf("the installation target was accepted as a tenant order profile: %v", err)
	}
	f.guard.cfg.Namespace, f.guard.cfg.Writer, f.guard.cfg.Qualifier = target, writer, WriterIdentity{}
	f.guard.lease.Namespace, f.guard.lease.Writer = target, writer
	vwc := jsonObject(f.guard.object)
	hook := vwc["webhooks"].([]any)[0].(map[string]any)
	hook["namespaceSelector"] = map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": target.Namespace}}
	delete(hook, "matchConditions")
	f.guard.object = f.guard.encode(vwc)
	f.guard.bindRevision()
	admission, err := NewCNPGInstallationAdmission(target, writer)
	if err != nil {
		t.Fatal(err)
	}
	f.admission = admission
	signed, err := f.collect()
	if err != nil || signed.Lease.Namespace != target || signed.Lease.Writer != writer {
		t.Fatalf("empty installation did not issue the three-kind guard lease: %v", err)
	}
	guardConfig := f.guard.cfg
	guardConfig.ReadLease = func(context.Context) (CNPGSignedWriterGuardLease, error) { return signed, nil }
	guard, err := NewCNPGWriterGuard(guardConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []NamespaceTarget{target, tenant} {
		if until, err := guard.Confirm(t.Context(), scope, writer); err != nil || until.IsZero() {
			t.Fatalf("guard was not available for the installed target: %v", err)
		}
	}
	recreatedWriter := writer
	recreatedWriter.UID = uid(739)
	if until, err := guard.Confirm(t.Context(), target, recreatedWriter); err == nil || !until.IsZero() {
		t.Fatal("the proof accepted a recreated ServiceAccount")
	}
	for _, change := range []func(*NamespaceTarget){
		func(ns *NamespaceTarget) { ns.Scope.InstallationID = "other-installation" },
		func(ns *NamespaceTarget) { ns.Scope.Address.EnvironmentID = "" },
		func(ns *NamespaceTarget) { ns.ClusterID = "another-cluster" },
		func(ns *NamespaceTarget) { ns.Namespace = "prt-iori" },
		func(ns *NamespaceTarget) { ns.NamespaceUID = uid(740) },
	} {
		foreign := tenant
		change(&foreign)
		if until, err := guard.Confirm(t.Context(), foreign, writer); err == nil || !until.IsZero() {
			t.Fatal("the installation lease covered a foreign or malformed target")
		}
	}
}

func TestCNPGWriterGuardCollectorEnrollsOnlyTheInstalledCrossNamespaceWriter(t *testing.T) {
	for _, tc := range []struct {
		name, target, writer, qualifierNamespace string
		wantError                                error
	}{
		{"installed controller", "prt-cnpg", "system:serviceaccount:prt-iori:iori-controller", "prt-cnpg", nil},
		{"different target", "db-infra", "system:serviceaccount:prt-iori:iori-controller", "db-infra", dborderowner.ErrInvalid},
		{"different controller", "prt-cnpg", "system:serviceaccount:prt-iori:other-controller", "prt-cnpg", dborderowner.ErrInvalid},
		{"cross-namespace qualifier", "prt-cnpg", "system:serviceaccount:prt-iori:iori-controller", "prt-iori", dborderowner.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGWriterGuardCollectorFixture(t)
			cfg := f.cfg
			cfg.Namespace.Namespace = tc.target
			cfg.Writer.Username = tc.writer
			cfg.Qualifier.Username = "system:serviceaccount:" + tc.qualifierNamespace + ":qualifier"
			cfg.Profile.Namespace, cfg.Profile.Writer = cfg.Namespace, cfg.Writer
			if _, err := NewCNPGWriterGuardCollector(cfg); !errors.Is(err, tc.wantError) {
				t.Fatalf("collector enrollment returned %v, want %v", err, tc.wantError)
			}
		})
	}
}

func TestCNPGWriterGuardCollectorRefusesUnknownOrChangedFence(t *testing.T) {
	t.Run("initial signed evidence missing", func(t *testing.T) {
		f := newCNPGWriterGuardCollectorFixture(t)
		f.cfg.ReadFence = func(context.Context, CNPGWriterGuardFenceQuery) (CNPGWriterGuardFenceObservation, []byte, error) {
			return CNPGWriterGuardFenceObservation{}, nil, errors.New("sensitive authority detail")
		}
		if signed, err := f.collect(); err != dborderowner.ErrUnavailable || len(signed.Signature) != 0 || f.requests.Load() != 0 {
			t.Fatalf("unverified operator fence permitted the native probe: %v", err)
		}
	})
	t.Run("first receipt replayed on second challenge", func(t *testing.T) {
		f := newCNPGWriterGuardCollectorFixture(t)
		observe := f.cfg.ReadFence
		var prior CNPGWriterGuardFenceObservation
		var signature []byte
		f.cfg.ReadFence = func(ctx context.Context, query CNPGWriterGuardFenceQuery) (CNPGWriterGuardFenceObservation, []byte, error) {
			if signature != nil {
				return prior, signature, nil
			}
			observation, sig, err := observe(ctx, query)
			prior, signature = observation, sig
			return observation, sig, err
		}
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 3 || f.auditReads != 3 {
			t.Fatalf("replayed fence observation produced an artifact: %v", err)
		}
	})
	t.Run("operator interval changed after probe", func(t *testing.T) {
		f := newCNPGWriterGuardCollectorFixture(t)
		f.amendFence = func(observation *CNPGWriterGuardFenceObservation) {
			if len(f.challenges) == 2 {
				observation.Interval.ID = uid(850)
			}
		}
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 3 || f.auditReads != 3 {
			t.Fatalf("changed operator fence produced an artifact: %v", err)
		}
	})
	t.Run("VWC changed after probe", func(t *testing.T) {
		f := newCNPGWriterGuardCollectorFixture(t)
		f.amendAudit = func(*CNPGWriterGuardProbeAuditBatch) {
			vwc := jsonObject(f.guard.object)
			vwc["metadata"].(map[string]any)["resourceVersion"] = "999"
			f.guard.object = f.guard.encode(vwc)
		}
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 3 || len(f.challenges) != 1 {
			t.Fatalf("changed VWC produced an artifact: %v", err)
		}
	})
}

func TestCNPGWriterGuardCollectorRejectsUncorroboratedHTTP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		amend     func(*cnpgWriterGuardCollectorFixture)
		wantHits  int32
		wantAudit int
	}{
		{"unexpected success", func(f *cnpgWriterGuardCollectorFixture) { f.status = http.StatusCreated }, 1, 0},
		{"unavailable webhook", func(f *cnpgWriterGuardCollectorFixture) { f.status = http.StatusServiceUnavailable }, 1, 0},
		{"redirect", func(f *cnpgWriterGuardCollectorFixture) { f.status = http.StatusTemporaryRedirect }, 1, 0},
		{"Database rejected by RBAC", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendResponse = func(i int, body []byte) []byte {
				if i == 1 {
					denial := jsonObject(body)
					denial["message"] = "databases.postgresql.cnpg.io is forbidden: the user cannot create resource databases"
					return f.guard.encode(denial)
				}
				return body
			}
		}, 2, 0},
		{"DatabaseRole succeeded", func(f *cnpgWriterGuardCollectorFixture) {
			f.status, f.statusAt = http.StatusCreated, 2
		}, 3, 0},
		{"wrong serving key", func(f *cnpgWriterGuardCollectorFixture) {
			f.cfg.APIServer.SPKISHA256[0] ^= 1
			f.guard.cfg.APIServer = f.cfg.APIServer
		}, 0, 0},
		{"competing audit event", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) { batch.Events = append(batch.Events, batch.Events[0]) }
		}, 3, 1},
		{"audit from another API-server lifetime", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) { batch.APIServer.UID = uid(820) }
		}, 3, 1},
		{"audit actor changed", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) {
				event := jsonObject(batch.Events[0])
				event["user"].(map[string]any)["uid"] = uid(821)
				batch.Events[0] = f.guard.encode(event)
			}
		}, 3, 3},
		{"missing DatabaseRole audit", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) {
				if f.auditReads == 3 {
					batch.Events = nil
				}
			}
		}, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCNPGWriterGuardCollectorFixture(t)
			tc.amend(f)
			if signed, err := f.collect(); err == nil || len(signed.Signature) != 0 || f.requests.Load() != tc.wantHits || f.auditReads != tc.wantAudit {
				t.Fatalf("probe with incomplete provenance produced an artifact: %v, HTTP=%d, audit=%d", err, f.requests.Load(), f.auditReads)
			}
		})
	}
}

type cnpgWriterGuardCollectedRequest struct {
	uri      string
	body     []byte
	response []byte
}

type cnpgWriterGuardCollectorFixture struct {
	t              *testing.T
	guard          *cnpgWriterGuardFixture
	cfg            CNPGWriterGuardCollectorConfig
	fenceKey       ed25519.PrivateKey
	status         int
	statusAt       int
	httpRequests   [cnpgWriterGuardProbeCount]atomic.Pointer[cnpgWriterGuardCollectedRequest]
	requests       atomic.Int32
	auditReads     int
	namespaceReads int
	challenges     []string
	amendFence     func(*CNPGWriterGuardFenceObservation)
	amendAudit     func(*CNPGWriterGuardProbeAuditBatch)
	amendResponse  func(int, []byte) []byte
	admission      *CNPGInstallationAdmission
}

func newCNPGWriterGuardCollectorFixture(t *testing.T) *cnpgWriterGuardCollectorFixture {
	t.Helper()
	guard := newCNPGWriterGuardFixture(t)
	_, renderer, _, _ := cnpgOrderPlanFixture(t)
	fencePublicKey, fenceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &cnpgWriterGuardCollectorFixture{t: t, guard: guard, fenceKey: fenceKey, status: http.StatusForbidden}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(server.Close)
	guard.cfg.APIServer.Origin = server.URL
	guard.cfg.APIServer.SPKISHA256 = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	guard.cfg.Writer = renderer.profile.Writer
	f.cfg = CNPGWriterGuardCollectorConfig{Profile: renderer.profile, PlanApprovalKey: renderer.approvalKey,
		Namespace: guard.cfg.Namespace, Writer: guard.cfg.Writer,
		APIServer: guard.cfg.APIServer, VWCName: guard.cfg.VWCName, WebhookName: guard.cfg.WebhookName, Endpoint: guard.cfg.Endpoint,
		Qualifier: guard.cfg.Qualifier, CAFile: cnpgCreateClientTestCA(t, server.Certificate()), Timeout: 3 * time.Second,
		SigningKey: guard.key, FencePublicKey: fencePublicKey, ReadVWC: guard.readVWC, ReadFence: f.readFence, ReadAudit: f.readAudit,
		Credentials: func(_ context.Context, namespace NamespaceTarget, writer WriterIdentity) (string, error) {
			if namespace != guard.cfg.Namespace || writer != guard.cfg.Writer || guard.reads != 1 || len(f.challenges) != 1 || f.namespaceReads != 1 {
				t.Fatal("writer credential retrieved outside its enrolled and actively fenced boundary")
			}
			return "exact-native-writer", nil
		}, VerifyNamespace: func(_ context.Context, namespace NamespaceTarget) error {
			if namespace != guard.cfg.Namespace {
				t.Fatal("collector checked a different namespace lifetime")
			}
			f.namespaceReads++
			return nil
		}}
	return f
}

func (f *cnpgWriterGuardCollectorFixture) collect() (CNPGSignedWriterGuardLease, error) {
	f.t.Helper()
	collector, err := NewCNPGWriterGuardCollector(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return collector.Collect(f.t.Context())
}

func (f *cnpgWriterGuardCollectorFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	i := int(f.requests.Add(1)) - 1
	if i >= len(f.httpRequests) {
		f.t.Error("collector made an unexpected additional HTTP request")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Method != http.MethodPost || r.ProtoMajor != 1 || r.Header.Get("Authorization") != "Bearer exact-native-writer" ||
		r.Header.Get("Audit-ID") != "" || r.Header.Get("Impersonate-User") != "" || r.Header.Get("Idempotency-Key") != "" {
		f.t.Error("probe did not use the native single-exchange original writer credential")
	}
	status := http.StatusForbidden
	if i == f.statusAt {
		status = f.status
	}
	if status == http.StatusTemporaryRedirect {
		http.Redirect(w, r, "/redirected", status)
		return
	}
	fixture := f.guard.lease.Probes[i]
	response := fixture.Response
	if f.admission != nil {
		meta, _ := jsonObject(body)["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		target := CreateTarget{NamespaceTarget: f.cfg.Namespace, Kind: fixture.Target.Kind, Resource: fixture.Target.Resource, Name: name}
		review := jsonObject(fixtureReview(target, f.cfg.Writer, body, true))
		options := review["request"].(map[string]any)["options"].(map[string]any)
		options["fieldManager"], options["fieldValidation"] = r.URL.Query().Get("fieldManager"), r.URL.Query().Get("fieldValidation")
		code, result := callCNPGInstallationReview(f.t, f.admission, cnpgInstallationTestTLS(), f.guard.encode(review))
		if code != http.StatusOK || result.Allowed || result.Status == nil || len(result.AuditAnnotations) != 0 {
			f.t.Error("the actual installation handler did not deny the native dry run")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		status = result.Status.Code
		response = f.guard.encode(map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "code": status,
			"reason": result.Status.Reason, "message": fmt.Sprintf("admission webhook %q denied the request: %s", f.cfg.WebhookName, result.Status.Message)})
	}
	if f.amendResponse != nil {
		response = f.amendResponse(i, response)
	}
	f.httpRequests[i].Store(&cnpgWriterGuardCollectedRequest{uri: r.RequestURI, body: body, response: response})
	w.Header().Set("Audit-ID", fixture.AuditID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

func (f *cnpgWriterGuardCollectorFixture) readFence(_ context.Context, query CNPGWriterGuardFenceQuery) (CNPGWriterGuardFenceObservation, []byte, error) {
	f.challenges = append(f.challenges, query.Challenge)
	if query.Namespace != f.cfg.Namespace || query.Writer != f.cfg.Writer || query.APIServer != f.cfg.APIServer ||
		query.Revision != f.guard.lease.Revision || query.WebhookName != f.cfg.WebhookName || !jwsv1.ValidJTI(query.Challenge) {
		f.t.Fatal("fence challenge differed from the current protected enrollment")
	}
	lease := f.guard.lease
	observed := CNPGWriterGuardFenceObservation{Query: query, ObservedAt: time.Now().UTC(), Interval: CNPGWriterGuardFenceInterval{
		Mechanism: lease.Mechanism, ID: lease.ID, ActiveSince: lease.ActiveSince, ValidUntil: lease.ValidUntil}}
	if f.amendFence != nil {
		f.amendFence(&observed)
	}
	message, err := CNPGWriterGuardFenceProofBody(observed)
	if err != nil {
		f.t.Fatal(err)
	}
	return observed, ed25519.Sign(f.fenceKey, message), nil
}

func (f *cnpgWriterGuardCollectorFixture) readAudit(_ context.Context, query CNPGWriterGuardProbeAuditQuery) (CNPGWriterGuardProbeAuditBatch, error) {
	f.auditReads++
	i := f.auditReads - 1
	request := f.httpRequests[i].Load()
	target, guardProbe := query.Target, f.guard.lease.Probes[i]
	uri, err := url.ParseRequestURI(query.RequestURI)
	if err != nil {
		f.t.Fatal(err)
	}
	nonce, ok := strings.CutPrefix(uri.Query().Get("fieldManager"), cnpgCreateFieldManagerPrefix)
	if request == nil || f.requests.Load() != 3 || !ok || query.RequestURI != request.uri || query.RequestURI != CNPGWriterGuardProbeRequestURI(target, nonce) ||
		target.Kind != guardProbe.Target.Kind || query.APIServer != f.cfg.APIServer || query.AuditID != guardProbe.AuditID ||
		target.Name != cnpgWriterGuardProbeName(nonce) ||
		!dnsLabel.MatchString(target.Name) || len(target.Name) > 50 || cnpgOrderClusterName.MatchString(target.Name) {
		f.t.Fatal("audit query was detached from the exact native sentinel request")
	}
	event := jsonObject(guardProbe.Audit)
	event["auditID"], event["requestURI"] = query.AuditID, query.RequestURI
	event["requestReceivedTimestamp"], event["stageTimestamp"] = query.StartedAt, query.FinishedAt
	event["user"] = map[string]string{"username": f.cfg.Writer.Username, "uid": f.cfg.Writer.UID}
	event["objectRef"] = map[string]string{"namespace": target.Namespace, "name": target.Name, "resource": target.Resource,
		"apiGroup": cnpgGroup, "apiVersion": cnpgVersion}
	event["requestObject"] = json.RawMessage(request.body)
	event["responseObject"] = json.RawMessage(request.response)
	responseStatus := jsonObject(request.response)
	delete(responseStatus, "apiVersion")
	delete(responseStatus, "kind")
	event["responseStatus"] = responseStatus
	batch := CNPGWriterGuardProbeAuditBatch{APIServer: f.cfg.APIServer,
		CNPGQualificationAuditBatch: CNPGQualificationAuditBatch{Namespace: f.cfg.Namespace, Events: [][]byte{f.guard.encode(event)}}}
	if f.amendAudit != nil {
		f.amendAudit(&batch)
	}
	return batch, nil
}

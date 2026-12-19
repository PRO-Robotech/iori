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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestCNPGWriterGuardCollectorCertifiesNativeDenial(t *testing.T) {
	f := newCNPGWriterGuardCollectorFixture(t)
	signed, err := f.collect()
	if err != nil || f.requests.Load() != 1 || f.auditReads != 1 || len(f.challenges) != 2 || f.challenges[0] == f.challenges[1] || f.guard.reads != 2 || f.namespaceReads != 2 {
		t.Fatalf("incomplete protected collection: %v, HTTP=%d, audit=%d, fence=%v, VWC=%d, namespace=%d", err, f.requests.Load(),
			f.auditReads, f.challenges, f.guard.reads, f.namespaceReads)
	}
	if !bytes.Equal(signed.Lease.Probe.Request, f.httpRequest.Load().body) || signed.Lease.ID != f.guard.lease.ID ||
		signed.Lease.Revision != f.guard.lease.Revision || signed.Lease.ValidUntil.After(f.guard.lease.ValidUntil) {
		t.Fatal("signed lease lost the actual probe, fence identity or VWC revision")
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
			profile := cfg.Renderer.profile
			profile.Namespace, profile.Writer = cfg.Namespace, cfg.Writer
			renderer, err := NewCNPGOrderPlanRenderer(CNPGOrderPlanConfig{Profile: profile,
				ApprovedDirectory: cfg.Renderer.directory, ApprovalKey: cfg.Renderer.approvalKey})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Renderer = renderer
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
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 1 || f.auditReads != 1 {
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
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 1 || f.auditReads != 1 {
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
		if signed, err := f.collect(); err != dborderowner.ErrDenied || len(signed.Signature) != 0 || f.requests.Load() != 1 || len(f.challenges) != 1 {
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
		{"wrong serving key", func(f *cnpgWriterGuardCollectorFixture) {
			f.cfg.APIServer.SPKISHA256[0] ^= 1
			f.guard.cfg.APIServer = f.cfg.APIServer
		}, 0, 0},
		{"competing audit event", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) { batch.Events = append(batch.Events, batch.Events[0]) }
		}, 1, 1},
		{"audit from another API-server lifetime", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) { batch.APIServer.UID = uid(820) }
		}, 1, 1},
		{"audit actor changed", func(f *cnpgWriterGuardCollectorFixture) {
			f.amendAudit = func(batch *CNPGWriterGuardProbeAuditBatch) {
				event := jsonObject(batch.Events[0])
				event["user"].(map[string]any)["uid"] = uid(821)
				batch.Events[0] = f.guard.encode(event)
			}
		}, 1, 1},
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
	uri  string
	body []byte
}

type cnpgWriterGuardCollectorFixture struct {
	t              *testing.T
	guard          *cnpgWriterGuardFixture
	cfg            CNPGWriterGuardCollectorConfig
	fenceKey       ed25519.PrivateKey
	status         int
	httpRequest    atomic.Pointer[cnpgWriterGuardCollectedRequest]
	requests       atomic.Int32
	auditReads     int
	namespaceReads int
	challenges     []string
	amendFence     func(*CNPGWriterGuardFenceObservation)
	amendAudit     func(*CNPGWriterGuardProbeAuditBatch)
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
	f.cfg = CNPGWriterGuardCollectorConfig{Renderer: renderer, Namespace: guard.cfg.Namespace, Writer: guard.cfg.Writer,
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
	f.requests.Add(1)
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Method != http.MethodPost || r.ProtoMajor != 1 || r.Header.Get("Authorization") != "Bearer exact-native-writer" ||
		r.Header.Get("Audit-ID") != "" || r.Header.Get("Impersonate-User") != "" || r.Header.Get("Idempotency-Key") != "" {
		f.t.Error("probe did not use the native single-exchange original writer credential")
	}
	f.httpRequest.Store(&cnpgWriterGuardCollectedRequest{uri: r.RequestURI, body: body})
	if f.status == http.StatusTemporaryRedirect {
		http.Redirect(w, r, "/redirected", f.status)
		return
	}
	w.Header().Set("Audit-ID", f.guard.lease.Probe.AuditID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_, _ = w.Write(f.guard.lease.Probe.Response)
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

func (f *cnpgWriterGuardCollectorFixture) readAudit(ctx context.Context, query CNPGWriterGuardProbeAuditQuery) (CNPGWriterGuardProbeAuditBatch, error) {
	f.auditReads++
	request := f.httpRequest.Load()
	target, guardProbe := query.Target, f.guard.lease.Probe
	nonce, ok := strings.CutPrefix(query.RequestURI, "/apis/"+cnpgGroup+"/"+cnpgVersion+"/namespaces/"+f.cfg.Namespace.Namespace+"/clusters?dryRun=All&fieldManager="+cnpgCreateFieldManagerPrefix)
	nonce = strings.TrimSuffix(nonce, "&fieldValidation=Strict")
	if request == nil || !ok || query.RequestURI != request.uri || query.RequestURI != CNPGWriterGuardProbeRequestURI(target, nonce) ||
		query.APIServer != f.cfg.APIServer || query.AuditID != guardProbe.AuditID || !strings.HasPrefix(target.Name, "iori-writer-guard-") ||
		!dnsLabel.MatchString(target.Name) || len(target.Name) > 50 || cnpgOrderClusterName.MatchString(target.Name) {
		f.t.Fatal("audit query was detached from the exact native sentinel request")
	}
	if _, err := f.cfg.Renderer.LoadTarget(ctx, target); err != dborderowner.ErrDenied {
		f.t.Fatalf("sentinel must be denied before opening an approval file: %v", err)
	}
	event := jsonObject(guardProbe.Audit)
	event["auditID"], event["requestURI"] = query.AuditID, query.RequestURI
	event["requestReceivedTimestamp"], event["stageTimestamp"] = query.StartedAt, query.FinishedAt
	event["user"] = map[string]string{"username": f.cfg.Writer.Username, "uid": f.cfg.Writer.UID}
	event["objectRef"] = map[string]string{"namespace": target.Namespace, "name": target.Name, "resource": target.Resource,
		"apiGroup": cnpgGroup, "apiVersion": cnpgVersion}
	event["requestObject"] = json.RawMessage(request.body)
	batch := CNPGWriterGuardProbeAuditBatch{APIServer: f.cfg.APIServer,
		CNPGQualificationAuditBatch: CNPGQualificationAuditBatch{Namespace: f.cfg.Namespace, Events: [][]byte{f.guard.encode(event)}}}
	if f.amendAudit != nil {
		f.amendAudit(&batch)
	}
	return batch, nil
}

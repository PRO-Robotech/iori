// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	brokerTestNativeID = "00000080-0000-0000-0000-000000000009"
	brokerTestPrefix   = "infra/binding/data/account/enrolled"
	brokerTestToken    = "hvs.fixture-binding-once"
	brokerTestReply    = `{"request_id":"` + brokerTestNativeID + `","lease_id":"","lease_duration":0,"renewable":false,` +
		`"data":{"created_time":"2026-12-12T00:00:00.123456789Z","custom_metadata":null,"deletion_time":"","destroyed":false,"version":1},` +
		`"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}`
)

var brokerTestValues = OpenBaoBindingValues{CA: "fixture certificate", DSN: "fixture credential"}

func brokerConfig(server *httptest.Server) (OpenBaoBrokerConfig, dborderowner.EffectOrder, dborderowner.Binding) {
	return brokerConfigForOrigin(server.URL, server.Certificate())
}

func brokerConfigForOrigin(origin string, cert *x509.Certificate) (OpenBaoBrokerConfig, dborderowner.EffectOrder, dborderowner.Binding) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"},
		AttemptID: brokerTestUID(1), DecisionID: brokerTestUID(2)}
	sourceID := "db-" + strings.Repeat("a", 64)
	binding := dborderowner.Binding{SourceID: sourceID, LogicalVersion: "initial",
		Reference: workloaddelivery.Reference{Path: brokerTestPrefix + "/" + sourceID, Version: "1"}}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	vault := vaultkv.Endpoint{Origin: origin, KVMount: "infra/binding", Namespace: "owner/fixture", AuthMode: vaultkv.AuthProtectedOAuth}
	cfg := OpenBaoBrokerConfig{
		Scope: scope, Vault: vault, VaultPathPrefix: brokerTestPrefix, RootCAs: roots, Timeout: 2 * time.Second,
		ServerSPKISHA256: sha256.Sum256(cert.RawSubjectPublicKeyInfo),
		AuditClock: OpenBaoAuditClockPolicy{
			Source: OpenBaoAuditSource{Vault: vault, DeviceID: "binding-audit", DeviceEpoch: brokerTestUID(78),
				NamespaceID: "owner-fixture", MountAccessor: "binding-mount"},
			MaxSendToAudit: time.Millisecond,
		},
		AttestAuditClock: func(_ context.Context, query OpenBaoAuditClockQuery) (OpenBaoAuditClockProof, error) {
			now := time.Now()
			return OpenBaoAuditClockProof{Query: query, MeasuredAt: now, ExpiresAt: now.Add(2 * time.Second)}, nil
		},
		Identity: OpenBaoBrokerIdentity{Principal: "fixture-publisher", UID: brokerTestUID(3)}, FingerprintKeyID: "fixture-key",
		FingerprintKey: sha256.Sum256([]byte("fixture-key")),
		ExpectedBinding: func(key dborderowner.Key) (dborderowner.Binding, error) {
			if key != order.Key {
				return dborderowner.Binding{}, dborderowner.ErrDenied
			}
			return binding, nil
		},
		SignPermit: func(_ context.Context, claim OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error) {
			return SignedOpenBaoBindingPermit{Permit: dborderowner.EffectPermit{Intent: claim.Request.Intent,
				ID: brokerTestUID(4), RequestID: claim.Request.RequestID, ExpiresAt: time.Now().Add(time.Second).Truncate(time.Microsecond)},
				Proof: []byte("fixture-proof")}, nil
		},
		IssueCredential: func(_ context.Context, claim OpenBaoBindingClaim, signed SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
			if signed.Permit.Intent != claim.Request.Intent || signed.Permit.RequestID != claim.Request.RequestID || string(signed.Proof) != "fixture-proof" {
				return OpenBaoBindingCredential{}, dborderowner.ErrDenied
			}
			return OpenBaoBindingCredential{Claim: claim, Token: brokerTestToken, ExpiresAt: time.Now().Add(time.Second)}, nil
		},
	}
	return cfg, order, binding
}

func brokerTestUID(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }

func brokerFixture(t *testing.T, cfg OpenBaoBrokerConfig, order dborderowner.EffectOrder, consume consumeOpenBaoBindingPermit) *OpenBaoBroker {
	t.Helper()
	var plan dborderowner.EffectPlan
	cfg.CurrentPlan = func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error) { return plan, nil }
	broker, err := newOpenBaoBroker(cfg, consume)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := broker.Describe(order)
	if err != nil {
		t.Fatal(err)
	}
	plan = dborderowner.EffectPlan{Order: order, Operations: []dborderowner.EffectDescriptor{binding}}
	for _, operation := range []dborderowner.EffectOperation{
		dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole,
	} {
		op := binding
		op.Operation = operation
		plan.Operations = append(plan.Operations, op)
	}
	approvedDigest, err := broker.BindingPayloadDigest(order, brokerTestValues)
	if err != nil {
		t.Fatal(err)
	}
	sign := cfg.SignPermit
	broker.config.SignPermit = func(ctx context.Context, claim OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error) {
		if claim.Request.Intent.BindingPayloadDigest != approvedDigest {
			return SignedOpenBaoBindingPermit{}, dborderowner.ErrDenied
		}
		return sign(ctx, claim)
	}
	return broker
}

func brokerTestDispatch(permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) dborderowner.EffectDispatch {
	return dborderowner.EffectDispatch{Permit: permit, RequestID: request.RequestID, ConsumedAt: time.Now(),
		ProofDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(proof))}
}

func TestOpenBaoBrokerPostsExactlyOneCASZeroAfterWAL(t *testing.T) {
	var calls atomic.Int32
	var requestID atomic.Pointer[string]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		id := requestID.Load()
		expectedPath := "/v1/" + brokerTestPrefix + "/db-" + strings.Repeat("a", 64)
		if id == nil || r.Header.Get(OpenBaoEffectRequestHeader) != *id || r.Method != http.MethodPost || r.ProtoMajor != 1 ||
			r.RequestURI != expectedPath || r.Header.Get("X-Vault-Token") != brokerTestToken ||
			r.Header.Get("X-Vault-Namespace") != "owner/fixture" || r.Header.Get("X-Vault-No-Request-Forwarding") != "true" {
			t.Error("request did not match the WAL-confirmed native CAS write")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"options":{"cas":0},"data":{"ca":"fixture certificate","dsn":"fixture credential"}}` {
			t.Error("received different write body")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, brokerTestReply)
	}))
	defer server.Close()
	cfg, order, binding := brokerConfig(server)
	issue := cfg.IssueCredential
	cfg.IssueCredential = func(ctx context.Context, claim OpenBaoBindingClaim, permit SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
		if claim.Target != (OpenBaoBindingTarget{Vault: cfg.Vault, Binding: binding}) ||
			claim.Request.Intent.Order != order || claim.Request.Intent.Operation != dborderowner.CreateBinding ||
			claim.Request.Intent.PrincipalUID != cfg.Identity.UID {
			t.Fatal("different credential target")
		}
		return issue(ctx, claim, permit)
	}
	broker := brokerFixture(t, cfg, order, func(_ context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
		if !requestID.CompareAndSwap(nil, &request.RequestID) {
			return dborderowner.EffectDispatch{}, dborderowner.ErrConflict
		}
		if !jwsv1.ValidJTI(request.RequestID) || calls.Load() != 0 || string(proof) != "fixture-proof" ||
			!workloaddelivery.ValidMaterialDigest(request.Intent.ProviderPlanDigest) {
			t.Fatal("invalid effect consumption or early dispatch")
		}
		return brokerTestDispatch(permit, request, proof), nil
	})
	ctx := context.Background()
	receipt, err := broker.Write(ctx, order, brokerTestValues)
	if err != nil || requestID.Load() == nil || receipt != (OpenBaoBindingReceipt{BrokerRequestID: *requestID.Load(), VaultRequestID: brokerTestNativeID, Version: "1"}) {
		t.Fatalf("unexpected native receipt: %+v, %v", receipt, err)
	}
	receipt, err = broker.Write(ctx, order, brokerTestValues)
	if !errors.Is(err, dborderowner.ErrConflict) || receipt != (OpenBaoBindingReceipt{}) || calls.Load() != 1 {
		t.Fatalf("unexpected replay outcome: %+v, %v, count=%d", receipt, err, calls.Load())
	}
}

func TestOpenBaoBrokerRequiresEnrolledSPKI(t *testing.T) {
	var connects, requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connects.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()

	cfg, order, _ := brokerConfig(server)
	cfg.ServerSPKISHA256[0] ^= 1 // The server certificate remains valid under the configured CA.
	var consumes int
	broker := brokerFixture(t, cfg, order, func(_ context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
		consumes++
		return brokerTestDispatch(permit, request, proof), nil
	})
	receipt, err := broker.Write(t.Context(), order, brokerTestValues)
	if !errors.Is(err, ErrOpenBaoBindingUnconfirmed) || receipt != (OpenBaoBindingReceipt{}) ||
		consumes != 1 || connects.Load() != 1 || requests.Load() != 0 {
		t.Fatalf("unexpected key mismatch outcome: %v, consumes=%d, connections=%d, HTTP requests=%d",
			err, consumes, connects.Load(), requests.Load())
	}

	missing := broker.config
	missing.ServerSPKISHA256 = [sha256.Size]byte{}
	if broker, err := newOpenBaoBroker(missing, broker.consume); broker != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("constructed broker without a server key pin: %v", err)
	}
}

func TestOpenBaoBrokerRejectsWrongAuthorityOrExactBodyBeforeWrite(t *testing.T) {
	for _, testCase := range []string{"other scope", "other path", "other physical version", "different content", "credential claim", "credential TTL", "expired permit", "wrong dispatch", "WAL unavailable"} {
		t.Run(testCase, func(t *testing.T) {
			var writes atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { writes.Add(1) }))
			defer server.Close()
			cfg, order, binding := brokerConfig(server)
			broker := brokerFixture(t, cfg, order, func(_ context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
				if testCase == "WAL unavailable" {
					return dborderowner.EffectDispatch{}, errors.New("internal error with fixture credential")
				}
				if testCase != "wrong dispatch" {
					t.Error("receipt-independent rejection reached the WAL fence")
				}
				dispatch := brokerTestDispatch(permit, request, proof)
				dispatch.ProofDigest = "mismatched"
				return dispatch, nil
			})
			values := brokerTestValues
			switch testCase {
			case "other scope":
				order.Key.Scope.InstallationID = "unknown"
			case "other path":
				binding.Reference.Path = "infra/binding/data/outside/" + binding.SourceID
				broker.config.ExpectedBinding = func(dborderowner.Key) (dborderowner.Binding, error) { return binding, nil }
			case "other physical version":
				binding.Reference.Version = "2"
				broker.config.ExpectedBinding = func(dborderowner.Key) (dborderowner.Binding, error) { return binding, nil }
			case "different content":
				values.DSN += "-different"
			case "credential claim", "credential TTL":
				broker.config.IssueCredential = func(_ context.Context, claim OpenBaoBindingClaim, _ SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
					expires := time.Now().Add(time.Second)
					if testCase == "credential claim" {
						claim.Target.Binding.Reference.Path += "/wrong"
					} else {
						expires = time.Now().Add(time.Minute)
					}
					return OpenBaoBindingCredential{Claim: claim, Token: brokerTestToken, ExpiresAt: expires}, nil
				}
			case "expired permit":
				broker.config.SignPermit = func(ctx context.Context, claim OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error) {
					signed, err := cfg.SignPermit(ctx, claim)
					signed.Permit.ExpiresAt = time.Now().Add(-time.Second).Truncate(time.Microsecond)
					return signed, err
				}
			}
			receipt, err := broker.Write(context.Background(), order, values)
			if err == nil || strings.Contains(err.Error(), "fixture credential") || receipt != (OpenBaoBindingReceipt{}) || writes.Load() != 0 {
				t.Fatalf("unsafe admission outcome: %+v, %v, count=%d", receipt, err, writes.Load())
			}
		})
	}
}

func TestOpenBaoBrokerNeverRetriesAnAmbiguousWrite(t *testing.T) {
	var otherCalls atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherCalls.Add(1) }))
	defer other.Close()
	for _, testCase := range []string{"redirect", "connection lost", "caller canceled after write", "CAS conflict", "bad receipt"} {
		t.Run(testCase, func(t *testing.T) {
			var writes atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writes.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				switch testCase {
				case "redirect":
					http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
				case "connection lost":
					connection, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = connection.Close()
				case "caller canceled after write":
					cancel()
				case "CAS conflict":
					http.Error(w, "fixture secret in error", http.StatusBadRequest)
				case "bad receipt":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, strings.Replace(brokerTestReply, `"version":1`, `"version":2`, 1))
				}
			}))
			defer server.Close()
			cfg, order, _ := brokerConfig(server)
			cfg.RootCAs.AddCert(other.Certificate())
			spent := false
			broker := brokerFixture(t, cfg, order, func(_ context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
				if spent {
					return dborderowner.EffectDispatch{}, dborderowner.ErrConflict
				}
				spent = true
				return brokerTestDispatch(permit, request, proof), nil
			})
			receipt, err := broker.Write(ctx, order, brokerTestValues)
			if !errors.Is(err, ErrOpenBaoBindingUnconfirmed) || receipt != (OpenBaoBindingReceipt{}) {
				t.Fatalf("ambiguous response was accepted: %+v, %v", receipt, err)
			}
			receipt, err = broker.Write(context.Background(), order, brokerTestValues)
			if !errors.Is(err, dborderowner.ErrConflict) || receipt != (OpenBaoBindingReceipt{}) || writes.Load() != 1 || otherCalls.Load() != 0 {
				t.Fatalf("write was repeated or redirected: %+v, %v, count=%d, redirects=%d", receipt, err, writes.Load(), otherCalls.Load())
			}
		})
	}
}

func TestOpenBaoBrokerFingerprintBindsExactOrderAndOwnerKey(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("planning sent an OpenBao request") }))
	defer server.Close()
	cfg, order, _ := brokerConfig(server)
	consume := func(context.Context, dborderowner.EffectPermit, dborderowner.EffectRequest, []byte) (dborderowner.EffectDispatch, error) {
		t.Fatal("planning spent a permit")
		return dborderowner.EffectDispatch{}, dborderowner.ErrDenied
	}
	broker := brokerFixture(t, cfg, order, consume)
	first, err := broker.Describe(order)
	if err != nil {
		t.Fatal(err)
	}
	firstPayload, err := broker.BindingPayloadDigest(order, brokerTestValues)
	if err != nil {
		t.Fatal(err)
	}
	same, err := broker.Describe(order)
	if err != nil || same != first {
		t.Fatal("same approval produced different fingerprints")
	}
	order.DecisionID = brokerTestUID(55)
	otherOrder, err := broker.Describe(order)
	if err != nil || otherOrder.TargetDigest == first.TargetDigest || otherOrder.PlanDigest != first.PlanDigest {
		t.Fatal("changed admission decision did not change the exact target alone")
	}
	otherPayload, err := broker.BindingPayloadDigest(order, brokerTestValues)
	if err != nil || otherPayload == firstPayload {
		t.Fatal("changed admission decision did not change the payload fingerprint")
	}
	order.DecisionID = brokerTestUID(2)
	cfg.FingerprintKeyID = "fixture-key-next"
	cfg.FingerprintKey[0] ^= 0xff
	rotated := brokerFixture(t, cfg, order, consume)
	rekeyed, err := rotated.Describe(order)
	if err != nil || rekeyed.TargetDigest != first.TargetDigest || rekeyed.PlanDigest == first.PlanDigest {
		t.Fatal("frozen template was insensitive to the owner key ID")
	}
	rotatedPayload, err := rotated.BindingPayloadDigest(order, brokerTestValues)
	if err != nil || rotatedPayload == firstPayload {
		t.Fatal("payload fingerprint was insensitive to the owner key")
	}
}

func TestOpenBaoBrokerReceiptRejectsAmbiguousOrSecretReply(t *testing.T) {
	if got := openBaoInitialReceipt([]byte(brokerTestReply)); got != brokerTestNativeID {
		t.Fatalf("rejected OpenBao's native write receipt: %q", got)
	}
	for _, badReply := range []string{
		strings.Replace(brokerTestReply, `"version":1`, `"version":"1"`, 1),
		strings.Replace(brokerTestReply, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(brokerTestReply, `"version":1`, `"version":1,"dsn":"value"`, 1),
		strings.Replace(brokerTestReply, `"destroyed":false`, `"destroyed":true`, 1),
		strings.Replace(brokerTestReply, `"auth":null`, `"auth":{"token":"secret"}`, 1),
		strings.ReplaceAll(brokerTestReply, brokerTestNativeID, "failed"),
		brokerTestReply + "{}",
	} {
		if id := openBaoInitialReceipt([]byte(badReply)); id != "" {
			t.Error("ambiguous or credential-bearing reply was accepted")
		}
	}
}

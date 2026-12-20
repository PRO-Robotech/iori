// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func cnpgTestProjectedToken(t *testing.T, writer WriterIdentity, expiry time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"sub": writer.Username, "exp": expiry.Unix(), "jti": uid(81),
		"kubernetes.io": map[string]any{
			"namespace": "db-infra", "serviceaccount": map[string]string{"name": "effect-writer", "uid": writer.UID},
			"pod": map[string]string{"name": "database-owner", "uid": uid(82)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".ZXhhbXBsZQ"
}

func cnpgTestServerOnlyReview(t *testing.T, target CreateTarget, actor kubeobserve.PreparedWorkloadCreateActor,
	body []byte, attemptID string,
) []byte {
	t.Helper()
	wire := jsonObject(fixtureReview(target, WriterIdentity{Username: actor.Username, UID: actor.UID}, body, false))
	request := wire["request"].(map[string]any)
	user := request["userInfo"].(map[string]any)
	user["groups"] = []string{"system:serviceaccounts:" + actor.Namespace, "system:serviceaccounts", "system:authenticated"}
	user["extra"] = map[string][]string{
		"authentication.kubernetes.io/pod-name":      {actor.PodName},
		"authentication.kubernetes.io/pod-uid":       {actor.PodUID},
		"authentication.kubernetes.io/credential-id": {actor.CredentialID},
	}
	request["options"].(map[string]any)["fieldManager"] = cnpgCreateFieldManagerPrefix + attemptID
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func shortenCNPGTestPermit(sign SignCreatePermit) SignCreatePermit {
	return func(ctx context.Context, claim CreateClaim) (SignedCreatePermit, error) {
		signed, err := sign(ctx, claim)
		deadline, _ := ctx.Deadline()
		signed.Permit.ExpiresAt = deadline.UTC().Truncate(time.Microsecond)
		return signed, err
	}
}

func TestCNPGServerOnlyAdmissionRequiresExactLiveDispatch(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"instances":1}`)
	cfg, _, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
	cfg.APIServerURI, cfg.APIServerSPKI = "", [32]byte{}
	cfg.SignPermit = shortenCNPGTestPermit(cfg.SignPermit)
	writer := CNPGCreateClientConfig{Namespace: target.NamespaceTarget, Writer: cfg.Writer}
	if err := BindCNPGServerOnlyAdmission(&writer, &cfg); err != nil {
		t.Fatal(err)
	}
	actor, _, err := cnpgDispatchCredential(cnpgTestProjectedToken(t, writer.Writer, time.Now().Add(time.Minute)), writer.Writer)
	if err != nil {
		t.Fatal("fixture credential is invalid")
	}
	plan, err := cfg.ResolvePlan(t.Context(), target, writer.Writer)
	if err != nil {
		t.Fatal(err)
	}
	ports.resolve = 0
	peer := &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	review := cnpgTestServerOnlyReview(t, target, actor, body, cnpgFixtureAttemptID)
	denyUnarmed := func(raw []byte, transport *tls.ConnectionState) {
		t.Helper()
		_, result := call(t, cfg, transport, raw)
		if result.Allowed || len(result.AuditAnnotations) != 0 || ports.namespace != 0 || ports.resolve != 0 ||
			ports.sign != 0 || ports.consume != 0 {
			t.Fatal("unproved request reached CNPG admission authority")
		}
	}
	denyUnarmed(review, peer)
	send, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stop, err := writer.dispatches.arm(send, target, plan.intent(), cnpgFixtureAttemptID, actor)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	denyUnarmed(review, nil)
	for _, tc := range []struct{ current, replacement string }{
		{cnpgFixtureAttemptID, uid(90)},
		{actor.CredentialID, "JTI=" + uid(90)},
		{actor.PodUID, uid(90)},
		{actor.PodName, "another-pod"},
		{actor.UID, uid(90)},
		{"system:authenticated", "unexpected-group"},
		{target.Name, "another-database"},
		{`"instances":1`, `"instances":2`},
	} {
		if !bytes.Contains(review, []byte(tc.current)) {
			t.Fatal("missing mutation fixture")
		}
		denyUnarmed(bytes.ReplaceAll(review, []byte(tc.current), []byte(tc.replacement)), peer)
	}
	_, dry := call(t, cfg, peer, fixtureReview(target, cfg.Writer, body, true))
	if dry.Allowed || dry.Status == nil || dry.Status.Message != "CNPG CREATE was not authorized" ||
		ports.namespace != 0 || ports.resolve != 0 || ports.sign != 0 || ports.consume != 0 {
		t.Fatal("guard probe lost its denial or reached the permit journal")
	}
	_, allowed := call(t, cfg, peer, review)
	if !allowed.Allowed || len(allowed.AuditAnnotations) != 2 || ports.sign != 1 || ports.consume != 1 {
		t.Fatal("exact dispatch did not receive WAL-backed admission audit")
	}
	changedUID := bytes.ReplaceAll(review, []byte(uid(4)), []byte(uid(90)))
	_, replay := call(t, cfg, peer, changedUID)
	if replay.Allowed || len(replay.AuditAnnotations) != 0 || ports.sign != 1 || ports.consume != 1 {
		t.Fatal("second request consumed an active dispatch")
	}
}

func TestCNPGServerOnlyAdmissionRechecksDispatchBeforePermit(t *testing.T) {
	for _, mode := range []string{"canceled writer", "changed current plan", "outliving permit", "WAL refusal"} {
		t.Run(mode, func(t *testing.T) {
			target := fixtureTarget()
			body := fixtureBody(target, `{"instances":1}`)
			cfg, _, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
			writer := CNPGCreateClientConfig{Namespace: target.NamespaceTarget, Writer: cfg.Writer}
			if err := BindCNPGServerOnlyAdmission(&writer, &cfg); err != nil {
				t.Fatal(err)
			}
			actor, _, err := cnpgDispatchCredential(cnpgTestProjectedToken(t, writer.Writer, time.Now().Add(time.Minute)), writer.Writer)
			if err != nil {
				t.Fatal("fixture credential is invalid")
			}
			plan, err := cfg.ResolvePlan(t.Context(), target, writer.Writer)
			if err != nil {
				t.Fatal(err)
			}
			send, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			stop, err := writer.dispatches.arm(send, target, plan.intent(), cnpgFixtureAttemptID, actor)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			sign, consume := 0, 0
			switch mode {
			case "canceled writer":
				cfg.VerifyNamespace = func(context.Context, NamespaceTarget) error { cancel(); return nil }
			case "changed current plan":
				cfg.ResolvePlan = func(context.Context, CreateTarget, WriterIdentity) (CreatePlan, error) {
					plan.ProviderPlanDigest = "sha256:" + strings.Repeat("b", 64)
					return plan, nil
				}
			case "outliving permit":
				sign = 1
			case "WAL refusal":
				sign, consume = 1, 1
				cfg.SignPermit = shortenCNPGTestPermit(cfg.SignPermit)
				cfg.Consume = func(context.Context, CreateClaim, SignedCreatePermit) (dborderowner.EffectDispatch, error) {
					ports.consume++
					return dborderowner.EffectDispatch{}, dborderowner.ErrDenied
				}
			}
			peer := &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
			_, result := call(t, cfg, peer, cnpgTestServerOnlyReview(t, target, actor, body, cnpgFixtureAttemptID))
			if result.Allowed || len(result.AuditAnnotations) != 0 || ports.sign != sign || ports.consume != consume {
				t.Fatal("expired or changed dispatch obtained a permit or audit evidence")
			}
		})
	}
}

func TestCNPGWriterArmsServerOnlyAdmissionAfterReservation(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"instances":1}`)
	cfg, _, _ := fixtureConfig(t, target, body, dborderowner.CreateCluster)
	token := cnpgTestProjectedToken(t, cfg.Writer, time.Now().Add(time.Minute))
	actor, _, err := cnpgDispatchCredential(token, cfg.Writer)
	if err != nil {
		t.Fatal("fixture credential is invalid")
	}
	var reserved atomic.Pointer[string]
	var signCalls atomic.Int32
	cfg.SignPermit = shortenCNPGTestPermit(func(_ context.Context, claim CreateClaim) (SignedCreatePermit, error) {
		signCalls.Add(1)
		attempt := reserved.Load()
		if attempt == nil || claim.Request.CNPGAttemptID != *attempt {
			return SignedCreatePermit{}, dborderowner.ErrDenied
		}
		return SignedCreatePermit{Permit: dborderowner.EffectPermit{ID: uid(8), RequestID: claim.Request.RequestID,
			CNPGAttemptID: claim.Request.CNPGAttemptID, Intent: claim.Request.Intent}, Proof: []byte("fixture-proof")}, nil
	})
	cfg.Consume = func(_ context.Context, claim CreateClaim, signed SignedCreatePermit) (dborderowner.EffectDispatch, error) {
		return dborderowner.EffectDispatch{Permit: signed.Permit, RequestID: claim.Request.RequestID,
			ProofDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(signed.Proof)),
			ConsumedAt:  time.Now().UTC().Truncate(time.Microsecond)}, nil
	}
	cfg.ResolvePlan = func(ctx context.Context, target CreateTarget, writer WriterIdentity) (CreatePlan, error) {
		digest, err := CreateBodyDigest(target, body)
		return CreatePlan{Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: target.Scope, RequestID: "notes"},
			AttemptID: uid(6), DecisionID: uid(7)}, Operation: dborderowner.CreateCluster, Writer: writer,
			TargetDigest: TargetDigest(target, dborderowner.CreateCluster), PlanDigest: digest,
			ProviderPlanDigest: "sha256:" + strings.Repeat("a", 64)}, err
	}
	var callback atomic.Pointer[httptest.Server]
	created := cnpgCreateTestObject(t, body)
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt, hasPrefix := strings.CutPrefix(r.URL.Query().Get("fieldManager"), cnpgCreateFieldManagerPrefix)
		if !hasPrefix || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unexpected writer request", http.StatusForbidden)
			return
		}
		raw := cnpgTestServerOnlyReview(t, target, actor, body, attempt)
		webhook := callback.Load()
		if webhook == nil {
			http.Error(w, "webhook unavailable", http.StatusServiceUnavailable)
			return
		}
		response, err := webhook.Client().Post(webhook.URL+AdmissionPath, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Error("webhook TLS request failed")
			return
		}
		defer response.Body.Close()
		var result reviewResponse
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&result) != nil ||
			!result.Response.Allowed || len(result.Response.AuditAnnotations) != 2 {
			http.Error(w, "webhook did not authorize", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(created)
	}))
	defer api.Close()
	writer, order := cnpgCreateClientTestConfig(t, api, target, dborderowner.CreateCluster, body)
	writer.Credentials = func(context.Context, NamespaceTarget, WriterIdentity) (string, error) { return token, nil }
	reserve := writer.Reserve
	writer.Reserve = func(ctx context.Context, intent dborderowner.EffectIntent, attemptID string) error {
		if err := reserve(ctx, intent, attemptID); err != nil {
			return err
		}
		reserved.Store(&attemptID)
		return nil
	}
	if err := BindCNPGServerOnlyAdmission(&writer, &cfg); err != nil {
		t.Fatal(err)
	}
	handler, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	webhook := httptest.NewTLSServer(handler)
	defer webhook.Close()
	callback.Store(webhook)
	client, err := NewCNPGCreateClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(t.Context(), writer.Timeout/2)
	err = client.Create(short, order, target, dborderowner.CreateCluster, body)
	stop()
	if !errors.Is(err, dborderowner.ErrUnavailable) || reserved.Load() != nil || signCalls.Load() != 0 {
		t.Fatal("a partial exchange window reserved or sent a CREATE")
	}
	if err := client.Create(t.Context(), order, target, dborderowner.CreateCluster, body); err != nil || signCalls.Load() != 1 {
		t.Fatal("the writer's WAL-reserved request failed server-only admission")
	}
	writer.dispatches.mu.Lock()
	defer writer.dispatches.mu.Unlock()
	if len(writer.dispatches.active) != 0 {
		t.Fatal("the writer kept an active dispatch after completion")
	}
}

func TestCNPGServerOnlyWriterRetiresReservationAfterLostWALConfirmation(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"instances":1}`)
	admission, _, _ := fixtureConfig(t, target, body, dborderowner.CreateCluster)
	var sent atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent.Add(1) }))
	defer api.Close()
	writer, order := cnpgCreateClientTestConfig(t, api, target, dborderowner.CreateCluster, body)
	token := cnpgTestProjectedToken(t, writer.Writer, time.Now().Add(time.Minute))
	writer.Credentials = func(context.Context, NamespaceTarget, WriterIdentity) (string, error) { return token, nil }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var reservedIntent dborderowner.EffectIntent
	var reservedAttempt string
	reserve := writer.Reserve
	writer.Reserve = func(ctx context.Context, intent dborderowner.EffectIntent, attempt string) error {
		if err := reserve(ctx, intent, attempt); err != nil {
			return err
		}
		reservedIntent, reservedAttempt = intent, attempt
		cancel()
		return dborderowner.ErrUnavailable
	}
	retired := false
	writer.Retire = func(ctx context.Context, intent dborderowner.EffectIntent, attempt string) error {
		if ctx.Err() != nil || intent != reservedIntent || attempt == "" || attempt != reservedAttempt {
			t.Fatal("retirement did not receive a live context and the exact unsent reservation")
		}
		retired = true
		return nil
	}
	if err := BindCNPGServerOnlyAdmission(&writer, &admission); err != nil {
		t.Fatal(err)
	}
	client, err := NewCNPGCreateClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Create(ctx, order, target, dborderowner.CreateCluster, body); err != dborderowner.ErrUnavailable || !retired || sent.Load() != 0 {
		t.Fatalf("lost confirmation returned %v, retired=%v, requests=%d", err, retired, sent.Load())
	}
}

func TestCNPGDispatchRequiresUnexpiredMatchingProjectedCredential(t *testing.T) {
	writer := WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: uid(2)}
	for _, token := range []string{"opaque-token", cnpgTestProjectedToken(t, writer, time.Now().Add(-time.Minute)),
		cnpgTestProjectedToken(t, WriterIdentity{Username: writer.Username, UID: uid(90)}, time.Now().Add(time.Minute))} {
		if _, _, err := cnpgDispatchCredential(token, writer); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatal("server-only writer accepted an unusable projected credential")
		}
	}
}

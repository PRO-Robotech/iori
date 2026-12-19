// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGInstallationAdmissionStartsWithStrictNegativeProbe(t *testing.T) {
	target := fixtureTarget()
	target.Scope = dborderowner.Scope{InstallationID: target.Scope.InstallationID}
	target.Namespace, target.Name = "prt-cnpg", "iori-writer-guard-000000000000000000000001"
	writer := WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: uid(2)}
	admission, err := NewCNPGInstallationAdmission(target.NamespaceTarget, writer)
	if err != nil {
		t.Fatal(err)
	}
	dryRun := cnpgInstallationGuardReview(t, target, writer)
	assertCNPGInstallationDenial(t, admission, dryRun)

	if response, _ := callCNPGInstallationReview(t, admission, nil, dryRun); response != http.StatusForbidden {
		t.Fatalf("expected TLS check to reject a plaintext review, got %d", response)
	}
	for _, tc := range []struct {
		name, original, replacement string
		httpStatus, reviewStatus    int
	}{
		{"noncanonical review UID", uid(4), "invalid-uid", http.StatusBadRequest, 0},
		{"duplicate JSON field", `"dryRun":true`, `"dryRun":false,"dryRun":true`, http.StatusBadRequest, 0},
		{"different namespace", "prt-cnpg", "other-namespace", http.StatusOK, http.StatusBadRequest},
		{"converted native resource", `"requestResource":{"group":"postgresql.cnpg.io","resource":"clusters"`,
			`"requestResource":{"group":"postgresql.cnpg.io","resource":"databases"`, http.StatusOK, http.StatusBadRequest},
		{"different writer UID", writer.UID, uid(20), http.StatusOK, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := bytes.ReplaceAll(dryRun, []byte(tc.original), []byte(tc.replacement))
			if bytes.Equal(mutated, dryRun) {
				t.Fatal("missing fixture mutation")
			}
			status, response := callCNPGInstallationReview(t, admission, cnpgInstallationTestTLS(), mutated)
			if status != tc.httpStatus || response.Allowed || len(response.AuditAnnotations) != 0 {
				t.Fatalf("unexpected response status %d, review %+v", status, response)
			}
			if tc.reviewStatus != 0 && (response.UID != uid(4) || response.Status == nil || response.Status.Code != tc.reviewStatus) {
				t.Fatalf("unexpected review denial %+v", response)
			}
		})
	}
}

func TestCNPGInstallationAdmissionRequiresCurrentScopedDispatch(t *testing.T) {
	first := fixtureTarget()
	first.Namespace = "prt-cnpg"
	second := first
	second.Scope.Address.EnvironmentID = "ien-00000000000000002"
	second.Name = "other-database"
	firstHandler, firstReview, firstPorts := cnpgInstallationTestOwner(t, first)
	secondHandler, secondReview, secondPorts := cnpgInstallationTestOwner(t, second)
	writer := firstHandler.(*handler).cfg.Writer
	admission, err := NewCNPGInstallationAdmission(first.NamespaceTarget, writer)
	if err != nil {
		t.Fatal(err)
	}
	probeTarget := first
	probeTarget.Name = "iori-writer-guard-000000000000000000000001"
	dryRun := cnpgInstallationGuardReview(t, probeTarget, writer)
	assertCNPGInstallationDenial(t, admission, firstReview)

	releaseFirst, err := admission.Activate(firstHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseFirst()
	if _, err := admission.Activate(secondHandler); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("another scope replaced the acquired owner, err=%v", err)
	}
	assertCNPGInstallationDenial(t, admission, dryRun)
	assertCNPGInstallationDenial(t, admission, secondReview)
	if *firstPorts != (testPorts{}) || *secondPorts != (testPorts{}) {
		t.Fatal("an unassigned order or a dry-run reached admission authority")
	}
	assertCNPGInstallationApproval(t, admission, firstReview, first.Scope, firstPorts)
	releaseFirst()
	assertCNPGInstallationDenial(t, admission, secondReview)
	assertCNPGInstallationDenial(t, admission, dryRun)

	releaseSecond, err := admission.Activate(secondHandler)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseSecond()
	releaseFirst()
	assertCNPGInstallationDenial(t, admission, firstReview)
	assertCNPGInstallationDenial(t, admission, dryRun)
	if *secondPorts != (testPorts{}) {
		t.Fatal("second owner received an unassigned operation")
	}
	assertCNPGInstallationApproval(t, admission, secondReview, second.Scope, secondPorts)
	assertCNPGInstallationDenial(t, admission, secondReview)
	if secondPorts.consume != 1 {
		t.Fatal("an already consumed dispatch reached the journal again")
	}
}

func TestCNPGInstallationAdmissionChecksActivationPins(t *testing.T) {
	target := fixtureTarget()
	cfg, _, _ := fixtureConfig(t, target, fixtureBody(target, `{"instances":1}`), dborderowner.CreateCluster)
	admission, err := NewCNPGInstallationAdmission(target.NamespaceTarget, cfg.Writer)
	if err != nil {
		t.Fatal(err)
	}
	mtls, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []http.Handler{mtls, http.NotFoundHandler(), nil} {
		if _, err := admission.Activate(candidate); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("activation accepted a handler without the server-only dispatch gate, err=%v", err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"installation", func(c *Config) { c.Namespace.Scope.InstallationID = "other-installation" }},
		{"cluster", func(c *Config) { c.Namespace.ClusterID = "other-cluster" }},
		{"namespace", func(c *Config) { c.Namespace.Namespace = "other-namespace" }},
		{"namespace UID", func(c *Config) { c.Namespace.NamespaceUID = uid(21) }},
		{"writer username", func(c *Config) { c.Writer.Username = "system:serviceaccount:db-infra:another-writer" }},
		{"writer UID", func(c *Config) { c.Writer.UID = uid(22) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := cfg
			tc.change(&foreign)
			writer := CNPGCreateClientConfig{Namespace: foreign.Namespace, Writer: foreign.Writer}
			if err := BindCNPGServerOnlyAdmission(&writer, &foreign); err != nil {
				t.Fatal(err)
			}
			candidate, err := New(foreign)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := admission.Activate(candidate); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("activation accepted changed %s, err=%v", tc.name, err)
			}
		})
	}
}

func cnpgInstallationTestOwner(t *testing.T, target CreateTarget) (http.Handler, []byte, *testPorts) {
	t.Helper()
	body := fixtureBody(target, `{"instances":1}`)
	cfg, _, ports := fixtureConfig(t, target, body, dborderowner.CreateCluster)
	cfg.SignPermit = shortenCNPGTestPermit(cfg.SignPermit)
	writer := CNPGCreateClientConfig{Namespace: target.NamespaceTarget, Writer: cfg.Writer}
	if err := BindCNPGServerOnlyAdmission(&writer, &cfg); err != nil {
		t.Fatal(err)
	}
	actor, _, err := cnpgDispatchCredential(cnpgTestProjectedToken(t, cfg.Writer, time.Now().Add(time.Minute)), cfg.Writer)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := cfg.ResolvePlan(t.Context(), target, cfg.Writer)
	if err != nil {
		t.Fatal(err)
	}
	ports.resolve = 0
	send, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	disarm, err := writer.dispatches.arm(send, target, plan.intent(), cnpgFixtureAttemptID, actor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(disarm)
	handler, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return handler, cnpgTestServerOnlyReview(t, target, actor, body, cnpgFixtureAttemptID), ports
}

func cnpgInstallationGuardReview(t *testing.T, target CreateTarget, writer WriterIdentity) []byte {
	t.Helper()
	body := fixtureBody(target, `{"instances":1}`)
	review := jsonObject(fixtureReview(target, writer, body, true))
	options := review["request"].(map[string]any)["options"].(map[string]any)
	options["fieldManager"] = cnpgCreateFieldManagerPrefix + cnpgFixtureAttemptID
	options["fieldValidation"] = "Strict"
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func cnpgInstallationTestTLS() *tls.ConnectionState {
	return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
}

func callCNPGInstallationReview(t *testing.T, admission http.Handler, peer *tls.ConnectionState, raw []byte) (int, admissionResponse) {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, AdmissionPath+"?timeout=5s", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = peer
	recorder := httptest.NewRecorder()
	admission.ServeHTTP(recorder, request)
	var result reviewResponse
	if recorder.Code == http.StatusOK {
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil || result.APIVersion != reviewVersion || result.Kind != "AdmissionReview" {
			t.Fatalf("expected an AdmissionReview v1, err=%v", err)
		}
	}
	return recorder.Code, result.Response
}

func assertCNPGInstallationDenial(t *testing.T, admission http.Handler, raw []byte) {
	t.Helper()
	status, response := callCNPGInstallationReview(t, admission, cnpgInstallationTestTLS(), raw)
	want := responseStatus{Code: http.StatusForbidden, Reason: "Forbidden", Message: "CNPG CREATE was not authorized"}
	if status != http.StatusOK || response.UID != uid(4) || response.Allowed || response.Status == nil ||
		*response.Status != want || len(response.AuditAnnotations) != 0 {
		t.Fatalf("expected the guard-compatible denial, got HTTP %d, review %+v", status, response)
	}
}

func assertCNPGInstallationApproval(t *testing.T, admission http.Handler, raw []byte, scope dborderowner.Scope, ports *testPorts) {
	t.Helper()
	status, response := callCNPGInstallationReview(t, admission, cnpgInstallationTestTLS(), raw)
	audit, err := ConsumptionAuditValue(ports.claim, ports.dispatch)
	if status != http.StatusOK || response.UID != uid(4) || !response.Allowed || response.Status != nil ||
		err != nil || len(response.AuditAnnotations) != 2 || response.AuditAnnotations[AuditAnnotationKey] != audit ||
		response.AuditAnnotations[AuditAnnotationKeyForRequest(uid(4))] != audit || ports.claim.Target.Scope != scope ||
		ports.namespace != 1 || ports.resolve != 1 || ports.sign != 1 || ports.consume != 1 {
		t.Fatalf("expected the acquired order's signed and consumed permit and audit evidence, err=%v", err)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestPrepareProtectedHTTPSConfinesDeliveryToSealedFileSet(t *testing.T) {
	approval := brokerApproval()
	const path = "db/data/credentials"
	const version = "9223372036854775807"
	config := workloaddelivery.Config{Version: 1, Scope: approval.Scope, Issuer: "https://kaname.test",
		KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", SubjectTokenAudience: approval.ProfileTokenAudience,
		VaultAudience: approval.VaultAudience, SubjectID: "service_account:" + approval.ServiceAccountID, KeyID: approval.ClientID,
		Bindings: []workloaddelivery.Binding{{Reference: workloaddelivery.Reference{Path: path, Version: version},
			Kind: "database", Key: "password", FileName: "db-password", DatabaseBindingDigest: provenanceDigest("7")}},
	}
	for _, test := range []struct {
		name    string
		files   []workloaddelivery.Value
		failure error
	}{
		{"exact set", []workloaddelivery.Value{{FileName: "db-password", Version: 9223372036854775807, Value: ""}}, nil},
		{"wrong version", []workloaddelivery.Value{{FileName: "db-password", Version: 17, Value: "unexpected"}}, workloaddelivery.ErrVault},
		{"extra file", []workloaddelivery.Value{{FileName: "db-password", Version: 9223372036854775807},
			{FileName: "unexpected", Version: 1, Value: "unexpected"}}, workloaddelivery.ErrVault},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				servePrepare(w, r, workloaddelivery.MaxPrepareDuration, func(_ context.Context, req workloaddelivery.PrepareRequest) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
					if !jwsv1.ValidJTI(req.AttemptID) || req.Pod != approval.Query || req.JobPrepareVersion != 0 ||
						string(req.ProfileAssertion) != "projected.profile.jwt" || string(req.FederationAssertion) != "projected.federation.jwt" {
						t.Error("delivery owner did not receive its exact locator and two assertions")
						return nil, nil, ErrApprovalDenied
					}
					return append([]workloaddelivery.Value(nil), test.files...), nil, nil
				})
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			values, err := workloaddelivery.PrepareProtected(t.Context(), config, server.URL, roots, approval.Query.PodName,
				approval.Query.PodUID, approval.Query.MaterialDigest, []byte("projected.profile.jwt"), []byte("projected.federation.jwt"))
			if err != test.failure {
				t.Fatalf("got delivery error %v, want %v", err, test.failure)
			}
			if err != nil && values != nil || err == nil && (len(values) != 1 || values[0] != test.files[0]) {
				t.Fatal("launcher accepted a partial or altered file set")
			}
		})
	}
}

func TestPrepareProtectedHTTPSEmptyRequiresOwnerAuthorization(t *testing.T) {
	approval := brokerApproval()
	for _, test := range []struct {
		name, reject string
		observations int32
	}{
		{name: "approved empty set", observations: 2},
		{name: "rejected federation token", reject: "token", observations: 1},
		{name: "approval changed during authorization", reject: "approval", observations: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var requests, observations, reviews, exchanges atomic.Int32
			broker := &Broker{
				installationID: approval.Scope.InstallationID, clusterID: approval.Scope.ClusterID,
				observe: func(_ context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
					current := approval
					if query != approval.Query {
						t.Error("empty prepare did not observe the requested Pod")
						return nil, ErrApprovalDenied
					}
					if observations.Add(1) == 2 && test.reject == "approval" {
						current.Projection.Revision = "2"
					}
					return &DeliveryApproval{Approval: current, Bindings: []workloaddelivery.Binding{}}, nil
				},
				reviewer: brokerReviewFunc(func(_ context.Context, assertion []byte, audience string, pod PodBinding) (ReviewedToken, error) {
					index := reviews.Add(1)
					wantPod := PodBinding{Namespace: approval.Scope.AccountID, ServiceAccount: approval.Scope.ApplicationID,
						ServiceAccountUID: approval.Scope.ServiceAccountUID, PodName: approval.Query.PodName, PodUID: approval.Query.PodUID}
					wantAssertion, wantAudience, id := "projected.profile.jwt", approval.ProfileTokenAudience, brokerUID("6")
					if index == 2 {
						wantAssertion, wantAudience, id = "projected.federation.jwt", "https://kaname.test", brokerUID("7")
					}
					if pod != wantPod || string(assertion) != wantAssertion || audience != wantAudience {
						t.Error("empty prepare did not bind both assertions to its exact Pod and audiences")
						return ReviewedToken{}, ErrTokenReviewDenied
					}
					if index == 2 && test.reject == "token" {
						return ReviewedToken{}, ErrTokenReviewDenied
					}
					return ReviewedToken{JWTID: id, ExpiresAt: time.Now().Add(time.Minute)}, nil
				}),
				token: brokerExchangeFunc(func(context.Context, []byte, TokenIdentity, func(context.Context, Credential) error) error {
					exchanges.Add(1)
					return ErrApprovalUnavailable
				}),
			}
			// The owner has no Vault credential or transport. Successful preparation
			// depends only on the two Pod reviews and the unchanged live approval.
			handler, err := NewPrepareHandler(&DeliveryOwner{broker: broker})
			if err != nil {
				t.Fatal(err)
			}
			server := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				handler.ServeHTTP(w, r)
			})
			values, err := prepareEmptyOverHTTPS(t, approval, server)
			if test.reject == "" {
				if err != nil || values == nil || len(values) != 0 {
					t.Fatalf("received %v, %v for approved empty set", values, err)
				}
			} else if err != workloaddelivery.ErrVault || values != nil {
				t.Fatalf("received %v, %v for rejected empty set", values, err)
			}
			if requests.Load() != 1 || reviews.Load() != 2 || exchanges.Load() != 0 || observations.Load() != test.observations {
				t.Fatalf("HTTP requests %d, observations %d, token reviews %d, exchanges %d",
					requests.Load(), observations.Load(), reviews.Load(), exchanges.Load())
			}
		})
	}
}

func TestPrepareSuccessTimingsDoNotExposeDeliveryMaterial(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	attempt := brokerUID("8")
	wire, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareRequest{
		Version: workloaddelivery.PrepareWireVersion, AttemptID: attempt, Pod: brokerApproval().Query,
		ProfileAssertion: []byte("projected.profile.jwt"), FederationAssertion: []byte("projected.federation.jwt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
	request.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	servePrepare(response, request, workloaddelivery.MaxDeploymentPrepareDuration, func(ctx context.Context, _ workloaddelivery.PrepareRequest) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
		d := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic)
		d.tokenReview, d.resolve = time.Millisecond, 2*time.Millisecond
		d.openingApproval, d.closingApproval = 3*time.Millisecond, 4*time.Millisecond
		d.exchange, d.read = 5*time.Millisecond, 6*time.Millisecond
		return []workloaddelivery.Value{{FileName: "db-password", Version: 1, Value: "private credential"}}, nil, nil
	})
	if response.Code != http.StatusOK {
		t.Fatalf("unexpected Prepare status %d", response.Code)
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if elapsed, ok := event["elapsed_ms"].(float64); !ok || elapsed < 0 {
		t.Fatal("missing total elapsed time")
	}
	delete(event, slog.TimeKey)
	delete(event, "elapsed_ms")
	expected := map[string]any{
		slog.LevelKey: "INFO", slog.MessageKey: "Iori workload Prepare completed",
		"trace":           workloaddelivery.PrepareTrace(attempt),
		"token_review_ms": 1.0, "resolve_ms": 2.0, "opening_approval_ms": 3.0, "closing_approval_ms": 4.0,
		"token_exchange_ms": 5.0, "read_ms": 6.0,
	}
	if !maps.Equal(event, expected) || bytes.Contains(logs.Bytes(), []byte(attempt)) {
		t.Fatal("unexpected fields or sensitive data in Prepare timings")
	}
}

func TestPrepareFailureDiagnosticUsesOnlyFixedFields(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	for _, test := range []struct {
		err                error
		status             int
		outcome            string
		stage              string
		marked             bool
		failOpenProjection bool
		extra              map[string]any
	}{
		{ErrApprovalUnavailable, http.StatusServiceUnavailable, "unavailable", "closing-projection", true, false, nil},
		{ErrApprovalDenied, http.StatusForbidden, "denied", "closing-projection", true, false, nil},
		{ErrApprovalUnavailable, http.StatusServiceUnavailable, "unavailable", "prepare-unclassified", false, false, nil},
		{ErrApprovalUnavailable, http.StatusServiceUnavailable, "unavailable", "opening-projection", false, true, nil},
		{ErrApprovalUnavailable, http.StatusServiceUnavailable, "unavailable", "guard-dispatch", false, false,
			map[string]any{"opening_approval_ms": float64(10), "closing_approval_ms": float64(12),
				"dispatch_ms": float64(3), "dispatch_start_remaining_ms": float64(500)}},
		{access.ErrUnauthenticated, http.StatusForbidden, "denied", "token-exchange", false, false,
			map[string]any{"token_exchange_reason": "kaname_401"}},
	} {
		t.Run(test.stage+"/"+test.outcome, func(t *testing.T) {
			query := brokerApproval().Query
			var observer *ApprovalObserver
			if test.failOpenProjection {
				fixture := newProvenanceFixture(t)
				query = fixture.query
				cfg := fixture.config(t)
				cfg.Projection = workloadProjectionSourceFunc(func(context.Context, WorkloadProjectionQuery) (*WorkloadProjection, error) {
					return nil, fmt.Errorf("%w: private projection dependency", test.err)
				})
				var err error
				observer, err = NewApprovalObserver(cfg)
				if err != nil {
					t.Fatal(err)
				}
			}
			wire, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareRequest{
				Version:             workloaddelivery.PrepareWireVersion,
				AttemptID:           brokerUID("8"),
				Pod:                 query,
				ProfileAssertion:    []byte("projected.profile.jwt"),
				FederationAssertion: []byte("projected.federation.jwt"),
			})
			if err != nil {
				t.Fatal(err)
			}
			logs.Reset()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
			request.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			servePrepare(response, request, workloaddelivery.MaxPrepareDuration, func(ctx context.Context, req workloaddelivery.PrepareRequest) ([]workloaddelivery.Value, *workloaddelivery.JobPrepareAcknowledgement, error) {
				if req.AttemptID != brokerUID("8") || req.JobPrepareVersion != 0 {
					t.Fatal("owner did not receive the exact Prepare attempt")
				}
				if observer != nil {
					_, err := observer.ObserveDelivery(ctx, req.Pod)
					return nil, nil, err
				}
				if test.marked {
					recordPrepareFailure(ctx, prepareStageClosingProjection)
					recordPrepareFailure(ctx, prepareStageClosingFence)
				}
				switch prepareStage(test.stage) {
				case prepareStageGuardDispatch:
					diagnostic := ctx.Value(prepareFailureKey{}).(*prepareDiagnostic)
					diagnostic.openingApproval = 10 * time.Millisecond
					diagnostic.closingApproval = 12 * time.Millisecond
					recordPrepareFailureDetail(ctx, prepareFailure{stage: prepareStageGuardDispatch,
						dispatch: prepareDispatchTiming{elapsed: 3 * time.Millisecond, remainingMS: 500}})
				case prepareStageTokenExchange:
					recordTokenExchangeFailure(ctx, prepareTokenKaname401)
				}
				return nil, nil, fmt.Errorf("%w: https://private.invalid/prepare?assertion=%s", test.err, req.FederationAssertion)
			})
			if response.Code != test.status || response.Body.String() != http.StatusText(test.status)+"\n" {
				t.Fatalf("unexpected Prepare response %d %q", response.Code, response.Body.String())
			}
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("expected one structured Prepare diagnostic: %v", err)
			}
			delete(event, slog.TimeKey)
			for _, k := range []string{"elapsed_ms", "stage_remaining_ms", "request_remaining_ms"} {
				ms, ok := event[k].(float64)
				if !ok || ms < 0 || ms > float64(workloaddelivery.MaxPrepareDuration.Milliseconds()) {
					t.Fatalf("invalid Prepare timing for %s", k)
				}
				delete(event, k)
			}
			want := map[string]any{
				slog.LevelKey:   "WARN",
				slog.MessageKey: "Iori workload Prepare failed",
				"stage":         test.stage,
				"outcome":       test.outcome,
			}
			maps.Copy(want, test.extra)
			if !maps.Equal(event, want) {
				t.Fatalf("unexpected Prepare diagnostic fields: want %v, got %v", want, event)
			}
		})
	}
}

func TestPrepareProtectedHTTPSRejectsNullValuesForEmptySet(t *testing.T) {
	var requests atomic.Int32
	values, err := prepareEmptyOverHTTPS(t, brokerApproval(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var request workloaddelivery.PrepareRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.Valid() {
			t.Errorf("invalid empty prepare request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareResponse{
			Version: workloaddelivery.PrepareWireVersion, AttemptID: request.AttemptID, Pod: request.Pod,
		})
		if err != nil {
			t.Errorf("cannot write null values response: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	if requests.Load() != 1 || err != workloaddelivery.ErrVault || values != nil {
		t.Fatalf("launcher accepted null values: requests %d, values %v, error %v", requests.Load(), values, err)
	}
}

func prepareEmptyOverHTTPS(t *testing.T, approval Approval, handler http.Handler) ([]workloaddelivery.Value, error) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := workloaddelivery.Config{Version: 1, Scope: approval.Scope, Issuer: "https://kaname.test",
		KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", SubjectTokenAudience: approval.ProfileTokenAudience,
		VaultAudience: approval.VaultAudience, SubjectID: "service_account:" + approval.ServiceAccountID, KeyID: approval.ClientID,
		Bindings: []workloaddelivery.Binding{},
	}
	return workloaddelivery.PrepareProtected(t.Context(), config, server.URL, roots, approval.Query.PodName, approval.Query.PodUID,
		approval.Query.MaterialDigest, []byte("projected.profile.jwt"), []byte("projected.federation.jwt"))
}

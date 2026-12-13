// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

type issuanceRecorderFunc func(context.Context, jobissuance.Attempt) (jobissuance.Receipt, error)

func (f issuanceRecorderFunc) Record(ctx context.Context, attempt jobissuance.Attempt) (jobissuance.Receipt, error) {
	return f(ctx, attempt)
}

func issuanceJobApproval() Approval {
	approval := brokerApproval()
	scope := approval.Scope
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: "run-a",
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	approval.Job = workloadgrant.JobProvenance{OwnerID: "job-owner", TargetID: approval.FenceTargetID, ControllerID: "job-controller",
		RunKey: key.RunKey, DefinitionDigest: scope.ProfileDigest, ChangeDigest: scope.ProfileDigest, Name: jobledger.JobName(key), UID: brokerUID("5")}
	approval.RootControllerUID = approval.Job.UID
	return approval
}

func issuanceBroker(approval Approval, bindings *[]workloaddelivery.Binding, token exchanger) *Broker {
	return &Broker{installationID: approval.Scope.InstallationID, clusterID: approval.Scope.ClusterID, token: token,
		observe: func(_ context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
			if query != approval.Query {
				return nil, ErrApprovalDenied
			}
			return &DeliveryApproval{Approval: approval, Bindings: *bindings}, nil
		},
		reviewer: brokerReviewFunc(func(_ context.Context, jwt []byte, audience string, pod PodBinding) (ReviewedToken, error) {
			if pod.Namespace != approval.Scope.AccountID || pod.PodUID != approval.Query.PodUID {
				return ReviewedToken{}, ErrTokenReviewDenied
			}
			result := ReviewedToken{ExpiresAt: time.Now().Add(time.Minute)}
			switch {
			case audience == approval.ProfileTokenAudience && string(jwt) == "profile.jwt.sig":
				result.JWTID = brokerUID("6")
			case audience == token.Issuer() && string(jwt) == "federation.jwt.sig":
				result.JWTID = brokerUID("7")
			default:
				return ReviewedToken{}, ErrTokenReviewDenied
			}
			return result, nil
		}),
	}
}

func TestJobIssuancePrepareRecordsExactEmptyBatch(t *testing.T) {
	approval := issuanceJobApproval()
	bindings := []workloaddelivery.Binding{}
	broker := issuanceBroker(approval, &bindings, brokerExchangeFunc(func(context.Context, []byte, TokenIdentity,
		func(context.Context, Credential) error,
	) error {
		t.Fatal("the approved empty batch required a Vault credential")
		return ErrApprovalUnavailable
	}))
	const attemptID = "12121212-1212-4212-8212-121212121212"
	wire, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareRequest{
		Version: 1, AttemptID: attemptID, Pod: approval.Query, ProfileAssertion: []byte("profile.jwt.sig"),
		FederationAssertion: []byte("federation.jwt.sig"), JobPrepareVersion: workloaddelivery.DurableJobPrepareVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name           string
		mutate         func(*Approval)
		missingJournal bool
		want           int
	}{
		{name: "exact empty set", want: http.StatusOK},
		{name: "empty Job without journal", missingJournal: true, want: http.StatusServiceUnavailable},
		{name: "invalid provenance", mutate: func(a *Approval) { a.Job.UID = brokerUID("9") }, want: http.StatusServiceUnavailable},
		{name: "foreign target", mutate: func(a *Approval) { a.Job.TargetID = "other-target" }, want: http.StatusServiceUnavailable},
		{name: "foreign fence target", mutate: func(a *Approval) { a.FenceTargetID = "other-target" }, want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := approval
			if test.mutate != nil {
				test.mutate(&current)
			}
			broker.observe = func(context.Context, ApprovalQuery) (*DeliveryApproval, error) {
				return &DeliveryApproval{Approval: current, Bindings: bindings}, nil
			}
			response := httptest.NewRecorder()
			var recorded int
			var receiptDigest string
			var recorder jobissuance.Recorder = issuanceRecorderFunc(func(_ context.Context, attempt jobissuance.Attempt) (jobissuance.Receipt, error) {
				recorded++
				meta := attempt.CanonicalMetadata()
				for _, exact := range []string{attemptID, approval.Scope.InstallationID, approval.Scope.AccountID, approval.Scope.EnvironmentID,
					approval.Scope.ApplicationID, approval.Scope.ProfileID, approval.Job.UID, approval.Job.RunKey,
					approval.Query.PodUID, approval.AuditID, `"bindings":[]`, `"generation":"1"`, `"revision":"2"`} {
					if !strings.Contains(meta, exact) {
						t.Fatalf("metadata missed %q", exact)
					}
				}
				if response.Body.Len() != 0 {
					t.Fatal("prepare wrote its response before confirming issuance")
				}
				receiptDigest = attempt.Digest()
				return jobissuance.Receipt{Digest: receiptDigest, RecordedAt: time.Now().UTC()}, nil
			})
			if test.missingJournal {
				recorder = nil
			}
			handler, err := NewPrepareHandler(&DeliveryOwner{broker: broker, jobTargetID: approval.Job.TargetID, jobIssuance: recorder})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(response, req)
			if response.Code != test.want {
				t.Fatalf("unexpected HTTP response %d", response.Code)
			}
			if test.want != http.StatusOK {
				if recorded != 0 {
					t.Fatal("unapproved Job provenance reached the receipt writer")
				}
				return
			}
			var result workloaddelivery.PrepareResponse
			if recorded != 1 || !jwsv1.DecodeCanonical(response.Body.Bytes(), &result) || result.AttemptID != attemptID ||
				result.Pod != approval.Query || result.Version != 1 || result.Values == nil || len(result.Values) != 0 ||
				!result.JobAcknowledgement.Matches(approval.Scope, approval.Query, attemptID) || result.JobAcknowledgement.ReceiptDigest != receiptDigest {
				t.Fatal("the exact empty batch did not acknowledge the confirmed receipt")
			}
		})
	}
}

func TestJobIssuancePrepareHTTPSWithholdsBatchOnUnconfirmedReceipt(t *testing.T) {
	approval := issuanceJobApproval()
	config := workloaddelivery.Config{
		Version: 1, Scope: approval.Scope, Issuer: "https://kaname.test",
		KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test",
		SubjectTokenAudience: approval.ProfileTokenAudience, VaultAudience: approval.VaultAudience,
		SubjectID: "service_account:" + approval.ServiceAccountID, KeyID: approval.ClientID,
		Bindings: []workloaddelivery.Binding{},
	}
	const attemptID = "12121212-1212-4212-8212-121212121212"
	broker := issuanceBroker(approval, &config.Bindings, brokerExchangeFunc(func(context.Context, []byte, TokenIdentity,
		func(context.Context, Credential) error,
	) error {
		t.Error("empty Job attempted to open Vault")
		return ErrApprovalUnavailable
	}))
	for _, attempt := range []struct {
		name         string
		err          error
		wrongReceipt bool
	}{
		{name: "confirmed"},
		{name: "WAL acknowledgement unavailable", err: jobissuance.ErrUnavailable},
		{name: "receipt for another issuance", wrongReceipt: true},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			var storedDigest atomic.Value
			recorder := issuanceRecorderFunc(func(_ context.Context, issued jobissuance.Attempt) (jobissuance.Receipt, error) {
				if !strings.Contains(issued.CanonicalMetadata(), `"attempt_id":"`+attemptID+`"`) {
					t.Error("the owner did not record the launcher's exact attempt")
					return jobissuance.Receipt{}, jobissuance.ErrUnavailable
				}
				if attempt.err != nil {
					return jobissuance.Receipt{}, attempt.err
				}
				digest := issued.Digest()
				storedDigest.Store(digest)
				if attempt.wrongReceipt {
					digest = "sha256:" + strings.Repeat("a", 64)
				}
				return jobissuance.Receipt{Digest: digest, RecordedAt: time.Now().UTC()}, nil
			})
			handler, err := NewPrepareHandler(&DeliveryOwner{broker: broker, jobTargetID: approval.Job.TargetID, jobIssuance: recorder})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(handler)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			got, err := workloaddelivery.PrepareProtectedJobBatch(t.Context(), config, server.URL, roots, approval.Query, attemptID,
				[]byte("profile.jwt.sig"), []byte("federation.jwt.sig"))
			if attempt.err != nil || attempt.wrongReceipt {
				if err != workloaddelivery.ErrVault || got.Marker != (workloaddelivery.PrepareMarker{}) || got.Values != nil {
					t.Fatalf("launcher accepted an unconfirmed batch: %v", err)
				}
				return
			}
			digest, recorded := storedDigest.Load().(string)
			if !recorded {
				t.Fatal("owner did not record an issuance")
			}
			want := workloaddelivery.PrepareMarker{Version: workloaddelivery.PrepareWireVersion,
				AttemptID: attemptID, Pod: approval.Query, ReceiptDigest: digest}
			if err != nil || got.Marker != want || got.Values == nil || len(got.Values) != 0 {
				t.Fatalf("launcher failed to bind the confirmed batch: %v", err)
			}
		})
	}
}

func TestDurableJobPrepareOwnerRejectsLegacyJobAndPreservesDeployment(t *testing.T) {
	const attemptID = "12121212-1212-4212-8212-121212121212"
	for _, test := range []struct {
		name       string
		job        bool
		jobVersion int
		want       int
	}{
		{name: "legacy Job init", job: true, want: http.StatusForbidden},
		{name: "unknown Job protocol", job: true, jobVersion: 2, want: http.StatusBadRequest},
		{name: "Deployment init", want: http.StatusOK},
		{name: "Job opt-in on Deployment", jobVersion: workloaddelivery.DurableJobPrepareVersion, want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			approval := brokerApproval()
			var recorder jobissuance.Recorder
			if test.job {
				approval = issuanceJobApproval()
				recorder = issuanceRecorderFunc(func(context.Context, jobissuance.Attempt) (jobissuance.Receipt, error) {
					t.Error("legacy Job request reached the receipt writer")
					return jobissuance.Receipt{}, jobissuance.ErrUnavailable
				})
			}
			bindings := []workloaddelivery.Binding{}
			broker := issuanceBroker(approval, &bindings, brokerExchangeFunc(func(context.Context, []byte, TokenIdentity,
				func(context.Context, Credential) error,
			) error {
				t.Error("request attempted to open Vault")
				return ErrApprovalUnavailable
			}))
			observe := broker.observe
			var observations int
			broker.observe = func(ctx context.Context, query ApprovalQuery) (*DeliveryApproval, error) {
				observations++
				return observe(ctx, query)
			}
			handler, err := NewPrepareHandler(&DeliveryOwner{broker: broker, jobTargetID: approval.Job.TargetID, jobIssuance: recorder})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareRequest{
				Version: workloaddelivery.PrepareWireVersion, AttemptID: attemptID, Pod: approval.Query,
				ProfileAssertion: []byte("profile.jwt.sig"), FederationAssertion: []byte("federation.jwt.sig"), JobPrepareVersion: test.jobVersion,
			})
			if err != nil {
				t.Fatal(err)
			}
			if test.jobVersion == 0 && bytes.Contains(wire, []byte("jobPrepareVersion")) {
				t.Fatal("legacy Prepare request format changed")
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != test.want {
				t.Fatalf("Prepare status = %d, want %d", response.Code, test.want)
			}
			if test.want != http.StatusOK {
				if observations != 0 || response.Body.String() != http.StatusText(test.want)+"\n" {
					t.Fatal("unsupported Prepare negotiation reached observation or received a batch")
				}
				return
			}
			var legacy struct {
				Version   int                              `json:"version"`
				AttemptID string                           `json:"attemptId"`
				Pod       workloaddelivery.PrepareQuery    `json:"pod"`
				Values    []workloaddelivery.PreparedValue `json:"values"`
			}
			if observations == 0 || !jwsv1.DecodeCanonical(response.Body.Bytes(), &legacy) ||
				legacy.Version != workloaddelivery.PrepareWireVersion || legacy.AttemptID != attemptID || legacy.Pod != approval.Query ||
				legacy.Values == nil || len(legacy.Values) != 0 {
				t.Fatal("current Deployment owner did not preserve the existing Prepare response")
			}
		})
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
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
		FederationAssertion: []byte("federation.jwt.sig"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Approval)
		want   int
	}{
		{name: "exact empty set", want: http.StatusOK},
		{name: "invalid provenance", mutate: func(a *Approval) { a.Job.UID = brokerUID("9") }, want: http.StatusServiceUnavailable},
		{name: "foreign target", mutate: func(a *Approval) { a.Job.TargetID = "other-target" }, want: http.StatusServiceUnavailable},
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
			recorder := issuanceRecorderFunc(func(_ context.Context, attempt jobissuance.Attempt) (jobissuance.Receipt, error) {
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
				return jobissuance.Receipt{Digest: attempt.Digest(), RecordedAt: time.Now().UTC()}, nil
			})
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
				result.Pod != approval.Query || result.Version != 1 || result.Values == nil || len(result.Values) != 0 {
				t.Fatal("the exact empty batch did not preserve the v1 Prepare response")
			}
		})
	}
}

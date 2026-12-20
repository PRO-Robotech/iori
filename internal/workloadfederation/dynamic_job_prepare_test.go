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
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDynamicPrepareJobConfirmsFederationAndDurableIssuance(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		status, records, reads    int
		migration, stopAfterIssue bool
		providerCalls             int
	}{
		{name: "accepted", status: http.StatusOK, records: 1, reads: 4},
		{name: "expired federation", status: http.StatusForbidden},
		{name: "different SA UID", status: http.StatusForbidden},
		{name: "missing journal", status: http.StatusServiceUnavailable},
		{name: "unconfirmed journal", status: http.StatusServiceUnavailable, records: 1, reads: 4},
		{name: "migration delivered to exact Pod", migration: true, status: http.StatusOK, records: 1, reads: 6, providerCalls: 1},
		{name: "migration broker absent", migration: true, status: http.StatusForbidden, records: 1, reads: 4},
		{name: "migration fence closes before release", migration: true, stopAfterIssue: true, status: http.StatusForbidden, records: 1, reads: 5, providerCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var selection workloaddelivery.JobMigrationSelection
			if tc.migration {
				selection = workloaddelivery.JobMigrationSelection{DecisionID: brokerUID("8"), ApprovalDigest: provenanceDigest("6")}
			}
			f := newJobProvenanceFixture(t, true, selection)
			base := f.provenanceFixture.config(t)
			config := f.config(t)
			config.ServiceAccountID, config.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
			base.ServiceAccountID, base.ClientID = config.ServiceAccountID, config.ClientID
			expires := timestamppb.New(time.Now().Add(time.Minute))
			if tc.name == "expired federation" {
				expires = timestamppb.New(time.Now().Add(-time.Second))
			}
			run := f.delivery.Run
			pair := run.Gate.Pair
			address := run.Key.Address
			var targetReads int
			config.LiveTargets = dynamicPrepareTarget(func(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
				if environment != address.EnvironmentID {
					t.Fatal("Job federation read another Environment")
				}
				targetReads++
				return &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{
					Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
						ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID},
					Mode: "active", Generation: pair.Generation, Revision: proto.Int64(pair.Revision),
				}, PlanState: "usable", ProtectedTargetsDigest: pair.TargetsDigest,
					ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: config.Scope.TargetID}},
					Current: &ioriv1.SpecSnapshot{Revision: pair.Revision, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{
						{Kind: "job", ComponentId: run.Key.ComponentID, RunKey: proto.String(run.Key.RunKey)},
					}}, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: run.Key.ComponentID, Fingerprint: run.DefinitionDigest}}},
					LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: config.ClusterID, Audience: config.VaultAudience,
						ServiceAccountId: config.ServiceAccountID, ClientId: config.ClientID, ExpiresAt: expires},
				}, nil
			})
			pod := PodBinding{Namespace: address.AccountID, ServiceAccount: address.ApplicationID, ServiceAccountUID: config.ServiceAccountUID,
				PodName: f.query.PodName, PodUID: f.query.PodUID}
			profile := testNativeReviewClaims()
			profile.Subject = pod.username()
			profile.Kubernetes = nativeReviewObject{Namespace: pod.Namespace,
				ServiceAccount: nativeReviewRef{Name: pod.ServiceAccount, UID: pod.ServiceAccountUID},
				Pod:            nativeReviewRef{Name: pod.PodName, UID: pod.PodUID}}
			profile.Audiences, profile.JWTID = []string{f.plan.DirectDelivery.SubjectTokenAudience}, brokerUID("6")
			federation := profile
			federation.Audiences, federation.JWTID = []string{provenanceFederationIssuer}, brokerUID("7")
			assertion, federated := testReviewAssertion(t, profile), testReviewAssertion(t, federation)
			var reviews, exchanges, guardReads atomic.Int32
			reviewer := dynamicPrepareReviewer(t, assertion, federated, profile, federation, &reviews)
			route, token := dynamicPrepareRoute(t, f.provenanceFixture, base, federated, &exchanges, &guardReads, "")
			if tc.name == "different SA UID" {
				config.ServiceAccountUID = brokerUID("9")
			}
			observer, err := NewJobApprovalObserver(config)
			if err != nil {
				t.Fatal(err)
			}
			response := &jobPrepareDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			const attemptID = "12121212-1212-4212-8212-121212121212"
			var records int
			var receipt string
			var recorder jobissuance.Recorder = issuanceRecorderFunc(func(_ context.Context, attempt jobissuance.Attempt) (jobissuance.Receipt, error) {
				records++
				metadata := attempt.CanonicalMetadata()
				if response.Body.Len() != 0 || !strings.Contains(metadata, f.jobUID) || !strings.Contains(metadata, pod.PodUID) ||
					!strings.Contains(metadata, run.Key.RunKey) || !strings.Contains(metadata, `"bindings":[]`) {
					t.Fatal("Job acknowledgement escaped the confirmed Pod and run")
				}
				if tc.name == "unconfirmed journal" {
					return jobissuance.Receipt{}, jobissuance.ErrUnavailable
				}
				receipt = attempt.Digest()
				return jobissuance.Receipt{Digest: receipt, RecordedAt: time.Now().UTC()}, nil
			})
			if tc.name == "missing journal" {
				recorder = nil
			}
			const dsn = "postgresql://fixture:fixture@db.local:5432/application"
			const ca = "-----BEGIN CERTIFICATE-----\nfixture"
			var providerCalls int
			var provider DeliverJobMigration
			if tc.providerCalls != 0 || !tc.migration {
				provider = func(_ context.Context, handoff JobMigrationHandoff) (JobMigrationMaterial, error) {
					providerCalls++
					witness := handoff.Witness
					if response.Body.Len() != 0 || records != 1 || reviews.Load() != 2 || handoff.Prepare.Digest != receipt ||
						handoff.AttemptID != attemptID || !time.Now().Before(handoff.ValidUntil) || witness.Selection != selection ||
						witness.Pod != f.query || witness.Run.JobUID != f.jobUID || witness.Run.Gate != run.Gate ||
						witness.Run.Key != run.Key || witness.ImageDigest != f.delivery.ImageDigest ||
						witness.ServiceAccountUID != config.ServiceAccountUID || witness.AuditID != brokerUID("4") ||
						!workloaddelivery.ValidMaterialDigest(witness.TemplateDigest) {
						t.Fatal("migration provider escaped the sealed run, live birth or confirmed delivery attempt")
					}
					if tc.stopAfterIssue {
						f.activeError = jobledger.ErrDenied
					}
					return JobMigrationMaterial{DSN: dsn, CA: ca, ValidUntil: time.Now().Add(time.Minute)}, nil
				}
			}
			var resolved, closed int
			handler, err := NewDynamicPrepareHandler(DynamicPrepareConfig{
				InstallationID: config.Scope.InstallationID, ClusterID: config.ClusterID, ProfileTokenAudience: profile.Audiences[0],
				FederationTokenAudience: config.FederationTokenAudience, Reviewer: reviewer, Routes: []ProtectedReadRoute{route}, JobTargetID: config.Scope.TargetID,
				Resolve: func(context.Context, PodBinding, ApprovalQuery) (ResolvedDeploymentDelivery, error) {
					t.Fatal("Job used the Deployment resolver")
					return ResolvedDeploymentDelivery{}, ErrApprovalDenied
				},
				ResolveJob: func(ctx context.Context, binding PodBinding, query ApprovalQuery) (ResolvedJobDelivery, error) {
					resolved++
					deadline, _ := ctx.Deadline()
					if reviews.Load() != 2 || binding != pod || query != f.query || time.Until(deadline) > workloaddelivery.MaxPrepareDuration {
						t.Fatal("Job resolution escaped both reviews or its original deadline")
					}
					return ResolvedJobDelivery{Observer: observer, Token: token, Issuance: recorder, Migration: provider, Close: func() { closed++ }}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := workloaddelivery.EncodePrepare(workloaddelivery.PrepareRequest{Version: 1, AttemptID: attemptID, Pod: f.query,
				ProfileAssertion: assertion, FederationAssertion: federated, JobPrepareVersion: workloaddelivery.DurableJobPrepareVersion})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloaddelivery.PreparePath, bytes.NewReader(wire))
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(response, req)
			if response.Code != tc.status || records != tc.records || f.projectionReads != tc.reads || resolved != 1 || closed != 1 ||
				exchanges.Load() != 0 || guardReads.Load() != 0 || providerCalls != tc.providerCalls {
				t.Fatalf("Job Prepare: HTTP %d, receipts %d, projection reads %d, target reads %d, resolved/closed %d/%d",
					response.Code, records, f.projectionReads, targetReads, resolved, closed)
			}
			if tc.status != http.StatusOK {
				if strings.Contains(response.Body.String(), dsn) || strings.Contains(response.Body.String(), ca) {
					t.Fatal("unconfirmed migration material escaped into the response")
				}
				return
			}
			var reply workloaddelivery.PrepareResponse
			if !jwsv1.DecodeCanonical(response.Body.Bytes(), &reply) || reply.JobAcknowledgement == nil ||
				reply.JobAcknowledgement.ReceiptDigest != receipt || reply.Values == nil || targetReads != tc.reads {
				t.Fatal("Job Prepare did not return the durable acknowledgement for this Pod")
			}
			if !tc.migration {
				if len(reply.Values) != 0 {
					t.Fatal("ordinary protected Job received unexpected files")
				}
				return
			}
			if !time.Now().Before(response.deadline) || len(reply.Values) != 2 ||
				reply.Values[0] != (workloaddelivery.PreparedValue{FileName: workloaddelivery.MigrationDatabaseURLFile, Version: "1", Value: dsn}) ||
				reply.Values[1] != (workloaddelivery.PreparedValue{FileName: workloaddelivery.MigrationDatabaseCAFile, Version: "1", Value: ca}) {
				t.Fatal("migration did not receive the two dedicated protected files")
			}
		})
	}
}

type jobPrepareDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *jobPrepareDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

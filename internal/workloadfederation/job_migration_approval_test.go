// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestReadSignedMigrationApprovalRequiresCurrentPreparedJob(t *testing.T) {
	selection := workloaddelivery.JobMigrationSelection{DecisionID: brokerUID("8"), ApprovalDigest: provenanceDigest("6")}
	f := newJobProvenanceFixture(t, true, selection)
	private := []byte(`{"approval":"private-test-receipt","signature":"opaque-test-signature"}`)
	f.plan.JobMigrationApproval = bytes.Clone(private)
	cfg := f.config(t)
	cfg.ServiceAccountID, cfg.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
	expiry := timestamppb.New(time.Now().Add(time.Minute))
	specDigest := f.snapshot.SpecDigest
	cfg.LiveTargets = dynamicPrepareTarget(func(context.Context, string) (*ioriv1.ControllerTarget, error) {
		target := nativeJobTestTarget(cfg, f.delivery.Run, f.snapshot, expiry)
		target.Current.SpecDigest = specDigest
		return target, nil
	})
	observer, err := NewJobApprovalObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := observer.ObserveDelivery(t.Context(), f.query)
	if err != nil || approved == nil || approved.jobMigration.SpecDigest != specDigest {
		t.Fatalf("did not observe the exact Job: %v", err)
	}
	handoff := JobMigrationHandoff{Witness: approved.jobMigration, AttemptID: brokerUID("7"), ValidUntil: time.Now().Add(time.Minute)}
	attempt, err := jobissuance.NewAttempt(handoff.AttemptID, approved.FenceTargetID, approved.Approval, approved.Bindings)
	if err != nil {
		t.Fatal(err)
	}
	handoff.Prepare = jobissuance.Receipt{Digest: attempt.Digest(), RecordedAt: time.Now()}
	raw, err := observer.ReadSignedMigrationApproval(t.Context(), handoff, selection.DecisionID)
	if err != nil || !bytes.Equal(raw, private) {
		t.Fatalf("did not recover the selected approval: %v", err)
	}
	raw[0] = 'x'
	if !bytes.Equal(f.plan.JobMigrationApproval, private) {
		t.Fatal("the returned permit aliases the private profile")
	}
	for _, tc := range []struct {
		name        string
		readReceipt jobissuance.Receipt
		readErr     error
		want        error
	}{
		{"exact WAL receipt", handoff.Prepare, nil, nil},
		{"durability unavailable", jobissuance.Receipt{}, jobissuance.ErrUnavailable, ErrApprovalUnavailable},
		{"different WAL receipt", jobissuance.Receipt{Digest: provenanceDigest("7"), RecordedAt: handoff.Prepare.RecordedAt}, nil, ErrApprovalDenied},
		{"different recording time", jobissuance.Receipt{Digest: handoff.Prepare.Digest, RecordedAt: time.Now().Add(time.Second)}, nil, ErrApprovalDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observer.ReadConfirmedMigrationApproval(t.Context(), handoff, selection.DecisionID,
				func(_ context.Context, q jobissuance.ReceiptLookup) (jobissuance.Receipt, error) {
					if q.Marker.AttemptID != handoff.AttemptID || q.Marker.ReceiptDigest != handoff.Prepare.Digest ||
						q.Scope != approved.Scope || q.Job != approved.Job || q.Pod != approved.Query || q.AuditID != approved.AuditID {
						t.Fatal("independent readback received a different Prepare query")
					}
					return tc.readReceipt, tc.readErr
				})
			if !errors.Is(err, tc.want) || (tc.want == nil && !bytes.Equal(got, private)) || (tc.want != nil && got != nil) {
				t.Fatalf("migration readback returned %v, want %v", err, tc.want)
			}
		})
	}
	requireDenied := func(handoff JobMigrationHandoff, decision string) {
		t.Helper()
		if got, err := observer.ReadSignedMigrationApproval(t.Context(), handoff, decision); !errors.Is(err, ErrApprovalDenied) || got != nil {
			t.Fatalf("foreign or revoked Job gained a permit: %v", err)
		}
	}
	requireDenied(handoff, brokerUID("9"))
	wrong := handoff
	wrong.Prepare.Digest = provenanceDigest("7")
	requireDenied(wrong, selection.DecisionID)
	wrong = handoff
	wrong.Witness.Pod.PodUID = brokerUID("9")
	// A wrong Pod fails the native observation, including its audit selector.
	if got, err := observer.ReadSignedMigrationApproval(t.Context(), wrong, selection.DecisionID); err == nil || got != nil {
		t.Fatalf("a different Pod read the receipt: %v", err)
	}
	specDigest = provenanceDigest("a")
	requireDenied(handoff, selection.DecisionID)
	specDigest = f.snapshot.SpecDigest
	f.activeError = jobledger.ErrStale
	requireDenied(handoff, selection.DecisionID)
}

func nativeJobTestTarget(cfg JobApprovalObserverConfig, run jobledger.ActiveRunQuery, snapshot *ioriv1.SpecSnapshot,
	expires *timestamppb.Timestamp,
) *ioriv1.ControllerTarget {
	pair, address := run.Gate.Pair, run.Key.Address
	return &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{
		Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID},
		Mode: "active", Generation: pair.Generation, Revision: proto.Int64(pair.Revision),
	}, PlanState: "usable", ProtectedTargetsDigest: pair.TargetsDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: cfg.Scope.TargetID}},
		Current:          proto.CloneOf(snapshot),
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: cfg.ClusterID, Audience: cfg.VaultAudience,
			ServiceAccountId: cfg.ServiceAccountID, ClientId: cfg.ClientID, ExpiresAt: expires},
	}
}

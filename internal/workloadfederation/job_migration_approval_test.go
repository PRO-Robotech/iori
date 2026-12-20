// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestReadSignedMigrationApprovalRequiresCurrentPreparedJob(t *testing.T) {
	selection := workloaddelivery.JobMigrationSelection{DecisionID: brokerUID("8"), ApprovalDigest: provenanceDigest("6")}
	f := newJobProvenanceFixture(t, true, selection)
	private := []byte(`{"approval":"private-test-receipt","signature":"opaque-test-signature"}`)
	f.plan.JobMigrationApproval = bytes.Clone(private)
	observer, err := NewJobApprovalObserver(f.config(t))
	if err != nil {
		t.Fatal(err)
	}
	approved, err := observer.ObserveDelivery(t.Context(), f.query)
	if err != nil || approved == nil {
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
	f.activeError = jobledger.ErrStale
	requireDenied(handoff, selection.DecisionID)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type projectionMetadataTestJournal struct {
	*guardCoordinatorFixture
	confirmed       map[uint16]walauthority.ObservationClaim
	acceptedResults map[uint16][32]byte
}

func (j *projectionMetadataTestJournal) ClaimAfterAcceptedObservationResult(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [32]byte, predecessor walauthority.ObservationClaim, result [32]byte) (walauthority.ObservationClaim, error) {
	if j.acceptedResults[predecessor.Step] != result {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	return j.ClaimAfterAcceptance(ctx, window, step, binding, []walauthority.ObservationClaim{predecessor})
}

func (j *projectionMetadataTestJournal) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [32]byte, predecessors []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	for _, predecessor := range predecessors {
		if j.accepted[predecessor.Step] != predecessor {
			return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
		}
	}
	return j.Claim(ctx, window, step, binding, predecessors)
}

func (j *projectionMetadataTestJournal) Confirm(_ context.Context, _ walauthority.ObservationWindow,
	claim walauthority.ObservationClaim) error {
	if _, exists := j.confirmed[claim.Step]; exists {
		return walauthority.ErrObservationConflict
	}
	j.confirmed[claim.Step] = claim
	return nil
}

func (j *projectionMetadataTestJournal) AcceptConfirmation(_ context.Context, _ walauthority.ObservationWindow,
	claim walauthority.ObservationClaim) error {
	if j.confirmed[claim.Step] != claim {
		return walauthority.ErrObservationConflict
	}
	j.accepted[claim.Step] = claim
	return nil
}

func (j *projectionMetadataTestJournal) AcceptObservationResult(ctx context.Context, window walauthority.ObservationWindow,
	claim walauthority.ObservationClaim, result [32]byte) error {
	if err := j.AcceptConfirmation(ctx, window, claim); err != nil {
		return err
	}
	j.acceptedResults[claim.Step] = result
	return nil
}

func (j *projectionMetadataTestJournal) SealConfirmedWithObservationResultOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [32]byte, steps []uint16, acceptedStep uint16, acceptedResult [32]byte) error {
	if acceptedStep != ProjectionMetadataTransitionStep || j.acceptedResults[acceptedStep] != acceptedResult {
		return walauthority.ErrObservationConflict
	}
	return j.SealConfirmedOnce(ctx, window, claims, result, steps)
}

func (j *projectionMetadataTestJournal) SealConfirmedOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [32]byte, steps []uint16) error {
	if !slices.Equal(steps, []uint16{1, 3, 4, 5, 7}) {
		return errors.New("incorrect durable acceptance requirements")
	}
	for _, step := range steps {
		if j.accepted[step] != claims[step-1] {
			return walauthority.ErrObservationConflict
		}
	}
	return j.SealOnce(ctx, window, claims, result)
}

func TestProjectionMetadataCoordinatorChargesBothAnchorsAndSealsOnce(t *testing.T) {
	fixture, guard, delivery := newGuardCoordinatorFixture(t)
	fixture.journal.now = fixture.journal.now.UTC()
	fixture.accepted = make(map[uint16]walauthority.ObservationClaim)
	journal := &projectionMetadataTestJournal{guardCoordinatorFixture: fixture, confirmed: make(map[uint16]walauthority.ObservationClaim),
		acceptedResults: make(map[uint16][32]byte)}
	var signers []*OwnerReceiptSigner
	var verifiers []*OwnerReceiptVerifier
	for i, role := range []ReceiptRole{ReceiptEffectRole, ReceiptPlanRole, ReceiptProjectionRole} {
		owner := ReceiptOwner{Role: role, Identity: "spiffe://site.test/" + string(role)}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(50 + i)}, ed25519.SeedSize))
		signer, err := NewProjectionMetadataOwnerReceiptSigner(owner, receiptKeyID, key)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := NewProjectionMetadataOwnerReceiptVerifier(owner, receiptKeyID, key.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		signers, verifiers = append(signers, signer), append(verifiers, verifier)
	}
	graph, err := NewProjectionMetadataObservationGraph("installation-a", signers[2].owner.Identity, verifiers[0], verifiers[1], verifiers[2])
	if err != nil {
		t.Fatal(err)
	}
	var selectors []string
	for _, character := range "1234567" {
		selectors = append(selectors, receiptTestDigest(string(character)))
	}
	pinned := fixture.scope.Target
	pin := ObservationOpeningScopePin{Address: pinned.Scope.Address, ClusterID: pinned.ClusterID, ControllerID: pinned.ControllerID,
		WorkloadTargetID: pinned.WorkloadTargetID, ComponentID: pinned.ComponentID}
	confirmedTarget := 0
	c, err := NewProjectionMetadataCoordinator(ProjectionMetadataCoordinatorConfig{Pin: pin, ProfileID: pinned.ProfileID,
		ProfileDigest: pinned.ProfileDigest, Slots: 2, Targets: fixture, Journal: journal, Graph: graph,
		Selectors: func(ObservationTarget, ProjectionMetadataRequest) ([]string, error) { return selectors, nil },
		ConfirmSealedTarget: func(ctx context.Context, target ObservationTarget) error {
			confirmedTarget++
			if ctx.Err() != nil || target.Scope != pinned.Scope || target.ProfileID != pinned.ProfileID {
				return errors.New("wrong sealed target")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.partition != guard.partition {
		t.Fatal("metadata windows use a different quota partition")
	}
	pinned.Scope.ProtectedTargetsDigest = fixture.target.GetProtectedTargetsDigest()
	c.now = func() time.Time { return fixture.journal.now }
	trust := ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/metadata-issuer", KeyID: "metadata-key",
		Authority: journal.Authority(), Scope: pin}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{95}, ed25519.SeedSize))
	signer, err := NewProjectionMetadataOpeningSigner(trust, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewProjectionMetadataOpeningVerifier(trust, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	query := ProjectionMetadataQuery{Scope: delivery.Approval.Scope, Vault: ProjectionMetadataVault(delivery.Endpoint),
		FenceTargetID: pin.WorkloadTargetID, ProtectedTargetsDigest: pinned.Scope.ProtectedTargetsDigest,
		FenceInventoryDigest: receiptTestDigest("f"), MaterialDigest: receiptTestDigest("a"), ACLDigest: receiptTestDigest("b"),
		VaultAudience: "vault-audience", ServiceAccountID: "workload-account", ClientID: "workload-client"}
	request := ProjectionMetadataRequest{Digest: receiptTestDigest("a"), Query: query, Deadline: fixture.deadline.UTC()}
	ctx := t.Context()
	signed, err := c.BeginSigned(ctx, request, signer)
	if err != nil || !slices.Equal(fixture.trace, []string{"epoch", "target", "begin"}) {
		t.Fatalf("metadata begin: %v, order %v", err, fixture.trace)
	}

	var outcomes []ObservationOutcome
	for i, ownerIndex := range []int{0, 1, 0, 2, 0, 1, 0} {
		step := uint16(i + 1)
		fixture.journal.now = fixture.journal.now.Add(time.Millisecond)
		now := c.now()
		opening, err := verifier.VerifyProjectionMetadata(now, signed.Openings[i], signers[ownerIndex].owner, step, selectors[i])
		if err != nil {
			t.Fatal(err)
		}
		var predecessors []ObservationOutcome
		if i > 0 {
			predecessors = outcomes[i-1:]
		}
		reserved, reservation, err := signer.ClaimAndSignProjectionMetadata(ctx, journal, now, opening, predecessors)
		if err != nil {
			t.Fatal(err)
		}
		receipt := OwnerReceipt{Slot: reserved.Slot, MeasuredAt: now, ResultDigest: receiptTestDigest("9")}
		signature, err := signers[ownerIndex].Sign(now, receipt)
		if err != nil {
			t.Fatal(err)
		}
		outcome := ObservationOutcome{Claim: reserved.Claim, Receipt: signature, MeasuredAt: now, ResultDigest: receipt.ResultDigest}
		outcomes = append(outcomes, outcome)
		if step == ProjectionMetadataTransitionStep {
			if err := c.AdvanceAcrossACL(ctx, receiptTestDigest("b"), signed.Openings[i], reservation, selectors[i], outcome, verifier); !errors.Is(err, walauthority.ErrObservationInvalid) {
				t.Fatalf("another request used the ACL transition: %v", err)
			}
			if err := c.AdvanceAcrossACL(ctx, request.Digest, signed.Openings[i], reservation, selectors[i], outcome, verifier); err != nil {
				t.Fatal(err)
			}
			if err := c.AdvanceAcrossACL(ctx, request.Digest, signed.Openings[i], reservation, selectors[i], outcome, verifier); !errors.Is(err, walauthority.ErrObservationConflict) {
				t.Fatalf("repeat ACL transition reached a second closing read: %v", err)
			}
		} else if ownerIndex == 0 {
			if err := journal.Confirm(ctx, opening.bound.window, reserved.Claim); err != nil {
				t.Fatal(err)
			}
			if err := journal.AcceptConfirmation(ctx, opening.bound.window, reserved.Claim); err != nil {
				t.Fatal(err)
			}
		}
	}
	last := fixture.accepted[7]
	delete(fixture.accepted, 7)
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes); !errors.Is(err, walauthority.ErrObservationConflict) {
		t.Fatalf("incomplete effect observations sealed: %v", err)
	}
	if confirmedTarget != 0 {
		t.Fatal("the failed seal reached fresh authority admission")
	}
	fixture.accepted[7] = last
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes); err != nil {
		t.Fatal(err)
	}
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes); !errors.Is(err, walauthority.ErrObservationConflict) {
		t.Fatalf("the successful window sealed a second time: %v", err)
	}
	if strings.Count(strings.Join(fixture.trace, " "), "target") != 2 || confirmedTarget != 1 {
		t.Fatalf("wrong quota or sealed-target admission count: %v / %d", fixture.trace, confirmedTarget)
	}
	fixture.trace = nil
	fixture.targetErr = status.Error(codes.ResourceExhausted, "request rate limit exceeded")
	if _, err := c.BeginSigned(ctx, request, signer); status.Code(err) != codes.ResourceExhausted ||
		!slices.Equal(fixture.trace, []string{"epoch", "target"}) {
		t.Fatalf("exhausted quota lost its status or opened a window: %v, order %v", err, fixture.trace)
	}
}

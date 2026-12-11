// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type metadataOpeningFixture struct {
	guard    openingFixture
	graph    *ObservationGraph
	bound    BoundObservation
	trust    ObservationOpeningTrust
	signer   *ObservationOpeningSigner
	verifier *ObservationOpeningVerifier
	owners   map[ReceiptRole]*OwnerReceiptSigner
	selects  []string
}

func newMetadataOpeningFixture(t *testing.T) metadataOpeningFixture {
	t.Helper()
	guard := newOpeningFixture(t)
	owners := make(map[ReceiptRole]*OwnerReceiptSigner)
	verifiers := make(map[ReceiptRole]*OwnerReceiptVerifier)
	for _, source := range guard.signers {
		if source.owner.Role == ReceiptProfileRole {
			continue
		}
		signer, err := NewProjectionMetadataOwnerReceiptSigner(source.owner, source.kid, source.key)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := NewProjectionMetadataOwnerReceiptVerifier(source.owner, source.kid, source.key.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		owners[source.owner.Role], verifiers[source.owner.Role] = signer, verifier
	}
	coordinator := owners[ReceiptProjectionRole].owner.Identity
	graph, err := NewProjectionMetadataObservationGraph(guard.config.Graph.installationID, coordinator,
		verifiers[ReceiptEffectRole], verifiers[ReceiptPlanRole], verifiers[ReceiptProjectionRole])
	if err != nil {
		t.Fatal(err)
	}
	trust := guard.config
	trust.Graph = graph
	signer, err := NewProjectionMetadataOpeningSigner(trust, guard.key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewProjectionMetadataOpeningVerifier(trust, guard.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	selectors := make([]string, len(graph.steps))
	for i := range selectors {
		selectors[i] = receiptTestDigest(strconv.Itoa(i + 1))
	}
	scope := guard.observation.bound.prepared.scope
	window := guard.observation.bound.window
	prepared, err := graph.Prepare(guard.journal.now, scope, window.Partition, window.Slot, selectors)
	if err != nil {
		t.Fatal(err)
	}
	window.ObservationOpening = prepared.JournalOpening()
	bound, err := prepared.BindAuthenticatedWindow(guard.journal.now, window)
	if err != nil {
		t.Fatal(err)
	}
	return metadataOpeningFixture{guard: guard, graph: graph, bound: bound, trust: trust, signer: signer,
		verifier: verifier, owners: owners, selects: selectors}
}

func (f metadataOpeningFixture) signed(t *testing.T) (ProjectionMetadataOpenings, VerifiedProjectionMetadataOpenings) {
	t.Helper()
	now := f.guard.journal.now
	signed, err := f.signer.SignProjectionMetadataOpenings(now, f.bound)
	if err != nil {
		t.Fatal(err)
	}
	scope := f.bound.prepared.scope
	verified, err := f.verifier.VerifyProjectionMetadataOpenings(now, signed, scope.RequestDigest, scope.ProofDigest)
	if err != nil {
		t.Fatal(err)
	}
	return signed, verified
}

func TestProjectionMetadataOpeningsRejectMixedPurposes(t *testing.T) {
	f := newMetadataOpeningFixture(t)
	guard := f.guard
	now := guard.journal.now
	metadata, bundle := f.signed(t)
	opening, ok := bundle.Step(1)
	if !ok || bundle.Target() != f.bound.Target() || !bundle.Deadline().Equal(f.bound.window.Deadline) {
		t.Fatal("verified metadata bundle did not retain its exact target and deadline")
	}
	guardToken, guardOpening := reservationOpening(t, guard, 1)
	if opening.owner != guardOpening.owner || opening.selector != guardOpening.selector {
		t.Fatal("purpose comparison does not use the same installed Effect owner and selector")
	}
	if opening.SameWindow(guardOpening) {
		t.Fatal("purpose was omitted from the window binding")
	}
	if _, err := NewObservationOpeningSigner(f.trust, guard.key); err != ErrObservationOpeningKey {
		t.Fatalf("Guard signer accepted metadata trust: %v", err)
	}
	if _, err := NewObservationOpeningVerifier(f.trust, guard.key.Public().(ed25519.PublicKey)); err != ErrObservationOpeningKey {
		t.Fatalf("Guard verifier accepted metadata trust: %v", err)
	}
	if _, err := NewProjectionMetadataOpeningVerifier(guard.config, guard.key.Public().(ed25519.PublicKey)); err != ErrObservationOpeningKey {
		t.Fatalf("metadata verifier accepted Guard trust: %v", err)
	}
	if _, err := f.signer.Sign(now, guard.observation, 1); err != ErrObservationOpening {
		t.Fatalf("metadata signer signed a Guard opening: %v", err)
	}
	if _, err := guard.signer.SignProjectionMetadataOpenings(now, f.bound); err != ErrObservationOpening {
		t.Fatalf("Guard signer signed a metadata opening: %v", err)
	}
	if _, err := guard.verifier.Verify(now, metadata.Openings[0], opening.owner, 1, opening.selector); err != ErrObservationOpening {
		t.Fatalf("Guard accepted the metadata opening: %v", err)
	}
	if _, err := f.verifier.Verify(now, metadata.Openings[0], opening.owner, 1, opening.selector); err != ErrObservationOpening {
		t.Fatalf("Guard method on metadata verifier accepted metadata: %v", err)
	}
	if _, err := f.verifier.VerifyProjectionMetadata(now, guardToken, opening.owner, 1, opening.selector); err != ErrObservationOpening {
		t.Fatalf("metadata accepted the Guard opening: %v", err)
	}
	if _, err := f.verifier.VerifyProjectionMetadata(now, metadata.CloseHandle, opening.owner, 1, opening.selector); err != ErrObservationOpening {
		t.Fatalf("metadata accepted the close handle as an addressed opening: %v", err)
	}
	if _, err := guard.verifier.verifyGuardClose(now, metadata.CloseHandle); err != walauthority.ErrObservationInvalid {
		t.Fatalf("Guard accepted the metadata close handle: %v", err)
	}
	guardClose, err := guard.signer.signBoundOpening(now, guard.observation.bound, guardObservationCloseType, guard.config.Graph.coordinator, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.verifyProjectionMetadataClose(now, guardClose); err != walauthority.ErrObservationInvalid {
		t.Fatalf("metadata accepted the Guard close handle: %v", err)
	}
	scope := f.bound.prepared.scope
	if _, err := f.verifier.VerifyProjectionMetadataOpenings(now, metadata, scope.RequestDigest, receiptTestDigest("3")); err != ErrObservationOpening {
		t.Fatalf("metadata accepted the wrong private ingress proof: %v", err)
	}
	var claims observationOpeningClaims
	if _, ok := jwsv1.DecodeBounded(metadata.Openings[0], projectionMetadataOpeningType, maxObservationOpeningSize, &claims); !ok {
		t.Fatal("metadata opening used a foreign JWS type")
	}
	claims.Phase = ReceiptGuardPhase
	relabelled := resignProjectionTestClaims(t, metadata.Openings[0], claims, guard.key)
	if _, err := f.verifier.VerifyProjectionMetadata(now, relabelled, opening.owner, 1, opening.selector); err != ErrObservationOpening {
		t.Fatalf("metadata accepted a correctly signed opening with Guard purpose: %v", err)
	}
}

func TestProjectionMetadataReceiptAndReservationRejectMixedPurposes(t *testing.T) {
	f := newMetadataOpeningFixture(t)
	guard := f.guard
	now := guard.journal.now
	_, bundle := f.signed(t)
	opening, _ := bundle.Step(1)
	_, guardOpening := reservationOpening(t, guard, 1)
	reserved, signed, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), guard.journal, now, opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.verifier.VerifyProjectionMetadataReservation(now, signed, opening); err != nil || got != reserved {
		t.Fatalf("metadata reservation lost its exact claim: %+v %v", got, err)
	}
	if _, err := guard.verifier.VerifyReservation(now, signed, guardOpening); err != ErrObservationReservation {
		t.Fatalf("Guard accepted a metadata reservation: %v", err)
	}
	if _, err := f.verifier.VerifyReservation(now, signed, opening); err != ErrObservationReservation {
		t.Fatalf("Guard reservation method accepted metadata: %v", err)
	}
	_, guardReservation, err := guard.signer.ClaimAndSign(t.Context(), guard.journal, now, guardOpening, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.VerifyProjectionMetadataReservation(now, guardReservation, opening); err != ErrObservationReservation {
		t.Fatalf("metadata accepted a Guard reservation: %v", err)
	}
	var claims observationReservationClaims
	if _, ok := jwsv1.DecodeBounded(signed, projectionMetadataReservationType, maxObservationReservationSize, &claims); !ok {
		t.Fatal("metadata reservation used a foreign JWS type")
	}
	claims.Phase = ReceiptGuardPhase
	relabelled := resignProjectionTestClaims(t, signed, claims, guard.key)
	if _, err := f.verifier.VerifyProjectionMetadataReservation(now, relabelled, opening); err != ErrObservationReservation {
		t.Fatalf("metadata accepted a correctly signed reservation with Guard purpose: %v", err)
	}

	receipt := OwnerReceipt{Slot: reserved.Slot, ResultDigest: receiptTestDigest("a"), MeasuredAt: now}
	metadataSigner := f.owners[ReceiptEffectRole]
	metadataReceipt, err := metadataSigner.Sign(now, receipt)
	if err != nil {
		t.Fatal(err)
	}
	outcome := ObservationOutcome{Claim: reserved.Claim, ResultDigest: receipt.ResultDigest, MeasuredAt: now, Receipt: metadataReceipt}
	if err := opening.VerifyOutcome(now, outcome); err != nil {
		t.Fatalf("metadata step lost the owner's exact signed result: %v", err)
	}
	if err := guardOpening.VerifyOutcome(now, outcome); err != ErrOwnerReceipt {
		t.Fatalf("Guard step accepted a metadata receipt: %v", err)
	}
	if _, err := guard.signers[0].Sign(now, receipt); err != ErrOwnerReceipt {
		t.Fatalf("Guard signer signed a metadata receipt slot: %v", err)
	}
	guardReceipt := receipt
	guardReceipt.Slot.Phase = ReceiptGuardPhase
	legacyCompact, err := guard.signers[0].Sign(now, guardReceipt)
	if err != nil {
		t.Fatal(err)
	}
	outcome.Receipt = legacyCompact
	if err := opening.VerifyOutcome(now, outcome); err != ErrOwnerReceipt {
		t.Fatalf("metadata accepted a Guard receipt for the same coordinates: %v", err)
	}
	var receiptClaims ownerReceiptClaims
	if _, ok := jwsv1.DecodeBounded(metadataReceipt, projectionMetadataReceiptType, maxOwnerReceiptSize, &receiptClaims); !ok {
		t.Fatal("metadata receipt used a foreign JWS type")
	}
	receiptClaims.Phase = ReceiptGuardPhase
	outcome.Receipt = resignProjectionTestClaims(t, metadataReceipt, receiptClaims, metadataSigner.key)
	if err := opening.VerifyOutcome(now, outcome); err != ErrOwnerReceipt {
		t.Fatalf("metadata accepted a correctly signed owner receipt with Guard purpose: %v", err)
	}
}

func resignProjectionTestClaims(t *testing.T, compact string, claims any, key ed25519.PrivateKey) string {
	t.Helper()
	body, err := ownerReceiptSegment(claims)
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(compact, ".")
	input := header + "." + body
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

type metadataTestAcceptedJournal struct {
	*graphJournal
	accepted map[uint16]walauthority.ObservationClaim
	checks   []uint16
}

func (j *metadataTestAcceptedJournal) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow, step uint16,
	binding [sha256.Size]byte, predecessors []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	j.checks = append(j.checks, step)
	if len(predecessors) != 1 || j.accepted[step-1] != predecessors[0] {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	return j.Claim(ctx, window, step, binding, predecessors)
}

type metadataTestAcceptedResultJournal struct {
	*metadataTestAcceptedJournal
	acceptedDigest [sha256.Size]byte
	resultChecks   int
}

func (j *metadataTestAcceptedResultJournal) ClaimAfterAcceptedObservationResult(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [sha256.Size]byte, predecessor walauthority.ObservationClaim, digest [sha256.Size]byte) (walauthority.ObservationClaim, error) {
	j.resultChecks++
	if step != ProjectionMetadataTransitionStep+1 || predecessor != j.accepted[ProjectionMetadataTransitionStep] || digest != j.acceptedDigest {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	return j.Claim(ctx, window, step, binding, []walauthority.ObservationClaim{predecessor})
}

func TestProjectionMetadataGraphKeepsExactPredecessorAcceptances(t *testing.T) {
	f := newMetadataOpeningFixture(t)
	_, bundle := f.signed(t)
	j := &metadataTestAcceptedResultJournal{metadataTestAcceptedJournal: &metadataTestAcceptedJournal{
		graphJournal: f.guard.journal, accepted: make(map[uint16]walauthority.ObservationClaim),
	}}
	roles := []ReceiptRole{ReceiptEffectRole, ReceiptPlanRole, ReceiptEffectRole, ReceiptProjectionRole, ReceiptEffectRole, ReceiptPlanRole, ReceiptEffectRole}
	var outcomes []ObservationOutcome
	var predecessors []ObservationOutcome
	for i, role := range roles {
		step := uint16(i + 1)
		opening, ok := bundle.Step(step)
		if !ok || opening.Owner().Role != role {
			t.Fatalf("metadata step %d lost installed role %s", step, role)
		}
		j.now = j.now.Add(time.Millisecond)
		switch step {
		case 2, 4, 6:
			if _, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j.graphJournal, j.now, opening, predecessors); err != walauthority.ErrObservationInvalid {
				t.Fatalf("step %d fell back to Claim without an atomic acceptance check: %v", step, err)
			}
			if _, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j, j.now, opening, predecessors); err != walauthority.ErrObservationConflict {
				t.Fatalf("step %d accepted its predecessor without durable acceptance: %v", step, err)
			}
			j.accepted[step-1] = predecessors[0].Claim
		case ProjectionMetadataTransitionStep + 1:
			transition := predecessors[0]
			j.accepted[ProjectionMetadataTransitionStep] = transition.Claim
			if _, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j.metadataTestAcceptedJournal, j.now, opening, predecessors); err != walauthority.ErrObservationInvalid {
				t.Fatalf("step %d accepted a backend with only claim acceptance: %v", step, err)
			}
			if _, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j, j.now, opening, predecessors); err != walauthority.ErrObservationConflict {
				t.Fatalf("step %d accepted a predecessor claim with no exact accepted outcome: %v", step, err)
			}
			aclOpening, _ := bundle.Step(ProjectionMetadataTransitionStep)
			accepted, err := aclOpening.verifyOutcomeDigest(j.now, transition)
			if err != nil {
				t.Fatal(err)
			}
			j.acceptedDigest = accepted
			changed := transition
			changed.ResultDigest = receiptTestDigest("e")
			changed.Receipt, err = f.owners[ReceiptProjectionRole].Sign(j.now, OwnerReceipt{
				Slot: f.bound.receiptSlot(changed.Claim), ResultDigest: changed.ResultDigest, MeasuredAt: changed.MeasuredAt,
			})
			if err != nil || aclOpening.VerifyOutcome(j.now, changed) != nil {
				t.Fatalf("alternate ACL receipt did not authenticate against the same claim: %v", err)
			}
			if _, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j, j.now, opening, []ObservationOutcome{changed}); err != walauthority.ErrObservationConflict {
				t.Fatalf("step %d accepted a different signed result on the same claim: %v", step, err)
			}
		}
		reserved, _, err := f.signer.ClaimAndSignProjectionMetadata(t.Context(), j, j.now, opening, predecessors)
		if err != nil {
			t.Fatalf("exact step %d could not reserve: %v", step, err)
		}
		result := OwnerReceipt{Slot: reserved.Slot, ResultDigest: receiptTestDigest("d"), MeasuredAt: j.now}
		compact, err := f.owners[role].Sign(j.now, result)
		if err != nil {
			t.Fatal(err)
		}
		outcome := ObservationOutcome{Claim: reserved.Claim, ResultDigest: result.ResultDigest, MeasuredAt: j.now, Receipt: compact}
		outcomes = append(outcomes, outcome)
		predecessors = []ObservationOutcome{outcome}
	}
	if !slices.Equal(j.checks, []uint16{2, 2, 4, 4, 6, 6}) || j.resultChecks != 3 {
		t.Fatalf("unexpected acceptance checks: claims=%v results=%d", j.checks, j.resultChecks)
	}
	if !slices.Equal(projectionMetadataAcceptedSteps(), []uint16{1, 3, 4, 5, 7}) {
		t.Fatal("metadata Seal lost its precise acceptance set")
	}
	if err := bundle.VerifyOutcomes(j.now, outcomes); err != nil {
		t.Fatalf("complete metadata graph failed to verify: %v", err)
	}
	slices.Reverse(outcomes)
	seal, err := f.bound.verifySeal(j.now, outcomes)
	if err != nil || seal.claims[ProjectionMetadataTransitionStep-1] != j.accepted[ProjectionMetadataTransitionStep] ||
		seal.outcomeDigests[ProjectionMetadataTransitionStep] != j.acceptedDigest {
		t.Fatalf("seal selected the wrong transition claim or signed outcome digest: %v", err)
	}
	if _, err := f.bound.SealOnce(t.Context(), j, j.now, f.graph.coordinator, outcomes); err != walauthority.ErrObservationInvalid {
		t.Fatalf("metadata could seal through the Guard path without durable acceptances: %v", err)
	}
}

func TestProjectionMetadataGraphSeparatesIdenticalTopologyFromGuard(t *testing.T) {
	f := newMetadataOpeningFixture(t)
	var guardSteps []ObservationStep
	for _, step := range f.graph.steps {
		owner := step.Verifier
		guardVerifier, err := NewOwnerReceiptVerifier(owner.owner, owner.kid, owner.key)
		if err != nil {
			t.Fatal(err)
		}
		guardSteps = append(guardSteps, ObservationStep{Verifier: guardVerifier, Predecessors: step.Predecessors})
	}
	guardGraph, err := NewObservationGraph(f.graph.installationID, f.graph.coordinator, guardSteps)
	if err != nil || guardGraph.Digest() == f.graph.Digest() {
		t.Fatalf("identical owners, keys and edges did not produce distinct purpose digests: %v", err)
	}
	if _, err := NewObservationGraph(f.graph.installationID, f.graph.coordinator, f.graph.steps); err != walauthority.ErrObservationInvalid {
		t.Fatalf("Guard graph accepted metadata receipt verifiers: %v", err)
	}
	if _, err := NewProjectionMetadataObservationGraph(f.graph.installationID, f.graph.coordinator,
		guardSteps[0].Verifier, guardSteps[1].Verifier, guardSteps[3].Verifier); err != walauthority.ErrObservationInvalid {
		t.Fatalf("metadata graph accepted Guard receipt verifiers: %v", err)
	}
	window := f.bound.window
	if _, err := f.graph.Prepare(f.guard.journal.now, f.bound.prepared.scope, sha256.Sum256([]byte("foreign partition")), window.Slot, f.selects); err != walauthority.ErrObservationInvalid {
		t.Fatalf("metadata graph accepted a window outside the shared controller partition: %v", err)
	}
	prepared, err := guardGraph.Prepare(f.guard.journal.now, f.bound.prepared.scope, window.Partition, window.Slot, f.selects)
	if err != nil || prepared.JournalOpening().ScopeDigest == window.ScopeDigest {
		t.Fatalf("same installed coordinates and topology shared a window digest across purposes: %v", err)
	}
}

func TestGuardObservationWireCompatibility(t *testing.T) {
	f := newGraphFixture(t)
	window := f.window
	window.ID = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	bound, err := f.bound.prepared.BindAuthenticatedWindow(f.opened, window)
	if err != nil {
		t.Fatal(err)
	}
	target := bound.Target()
	trust := ObservationOpeningTrust{Graph: f.ObservationGraph, Issuer: "spiffe://site.test/iori-observation", KeyID: "opening-key",
		Authority: window.Authority, Scope: ObservationOpeningScopePin{Address: target.Scope.Address, ClusterID: target.ClusterID,
			ControllerID: target.ControllerID, WorkloadTargetID: target.WorkloadTargetID, ComponentID: target.ComponentID}}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize))
	signer, err := NewObservationOpeningSigner(trust, key)
	if err != nil {
		t.Fatal(err)
	}
	opening, err := signer.signStepOpening(f.opened, bound, observationOpeningType, 1)
	if err != nil {
		t.Fatal(err)
	}
	closeHandle, err := signer.signBoundOpening(f.opened, bound, guardObservationCloseType, f.coordinator, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now, receipt := ownerReceiptFixture()
	receiptSigner, receiptVerifier := ownerReceiptPair(t, receipt.Slot.Owner, receiptKeyID,
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)))
	compact, err := receiptSigner.Sign(now, receipt)
	if err != nil {
		t.Fatal(err)
	}
	result, err := receiptVerifier.Verify(now, receipt.Slot.OpenedAt.Add(100*time.Millisecond), compact, receipt)
	if err != nil {
		t.Fatal(err)
	}
	// Frozen vectors reproduce the Guard protocol in ac98032. The JWS hashes
	// cover canonical headers, claims and deterministic Ed25519 signatures.
	for _, tc := range []struct {
		name string
		got  [sha256.Size]byte
		want string
	}{
		{"graph", f.Digest(), "264280b7463886c8f286ce08116ddc32d17fd9b8b92e831d0c15b9ad2edcdace"},
		{"window scope", window.ScopeDigest, "be731d06071410d9c36529f2a352db6eb141bdaad675945450abc0c07bc020d0"},
		{"opening JWS", sha256.Sum256([]byte(opening)), "e7b79088c4c900fd92b7837bb9981594058a9b511879d1b2a675044f306080b2"},
		{"close JWS", sha256.Sum256([]byte(closeHandle)), "c06e852d35c0a50f609ca4bd41c486a127a3dfeb17387c12e50bcd6109a774cc"},
		{"receipt JWS", sha256.Sum256([]byte(compact)), "49a0087bd5b8635b0e46412014161729196bc756eece5c8fe801c45bf561b816"},
		{"outcome", result, "81710664296c3c1271a6bc71d7d22becafd13e7766d6ef2d791df41c6f4ed59f"},
	} {
		if fmt.Sprintf("%x", tc.got) != tc.want {
			t.Errorf("Guard %s changed: got %x, want %s", tc.name, tc.got, tc.want)
		}
	}
}

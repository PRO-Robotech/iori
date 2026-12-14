// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type projectionMetadataTestJournal struct {
	*guardCoordinatorFixture
	confirmed       map[uint16]walauthority.ObservationClaim
	acceptedResults map[uint16][32]byte
	sealErr         error
	sealAttempts    int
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
	j.sealAttempts++
	if acceptedStep != ProjectionMetadataTransitionStep || j.acceptedResults[acceptedStep] != acceptedResult {
		return walauthority.ErrObservationConflict
	}
	if j.sealErr != nil {
		return j.sealErr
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

func currentProjectionMetadataProfile(context.Context) error { return nil }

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
			fixture.trace = append(fixture.trace, "sealed-target")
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
	signed, err := c.BeginSigned(ctx, request, signer, currentProjectionMetadataProfile)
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
			if err := c.AdvanceAcrossACL(ctx, receiptTestDigest("b"), signed.Openings[i], reservation, selectors[i], outcome, verifier, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationInvalid) {
				t.Fatalf("another request used the ACL transition: %v", err)
			}
			if err := c.AdvanceAcrossACL(ctx, request.Digest, signed.Openings[i], reservation, selectors[i], outcome, verifier, currentProjectionMetadataProfile); err != nil {
				t.Fatal(err)
			}
			if err := c.AdvanceAcrossACL(ctx, request.Digest, signed.Openings[i], reservation, selectors[i], outcome, verifier, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationConflict) {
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
	tampered := slices.Clone(outcomes)
	tampered[ProjectionMetadataTransitionStep-1].ResultDigest = receiptTestDigest("b")
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, tampered, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationInvalid) ||
		journal.sealAttempts != 0 {
		t.Fatalf("a modified transition reached the seal CAS: %v, %d attempts", err, journal.sealAttempts)
	}
	fixture.readEpochErr = walauthority.ErrObservationUnavailable
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationUnavailable) ||
		journal.sealAttempts != 0 {
		t.Fatalf("an unconfirmed epoch reached the seal CAS: %v, %d attempts", err, journal.sealAttempts)
	}
	fixture.readEpochErr = nil
	slices.Reverse(outcomes)

	last := fixture.accepted[7]
	delete(fixture.accepted, 7)
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationConflict) {
		t.Fatalf("incomplete effect observations sealed: %v", err)
	}
	if confirmedTarget != 0 {
		t.Fatal("the failed seal reached fresh authority admission")
	}
	fixture.accepted[7] = last

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	journal.sealErr = errors.Join(context.DeadlineExceeded, errors.New("private-wal-message"))
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes, currentProjectionMetadataProfile); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("seal changed the journal error: %v", err)
	}
	if confirmedTarget != 0 {
		t.Fatal("an unconfirmed seal reached fresh authority admission")
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil || len(event) != 9 ||
		event[slog.MessageKey] != "Iori projection metadata seal failed" || event[slog.LevelKey] != "WARN" ||
		event["stage"] != "seal-cas" || event["reason"] != "deadline" || event["seal_cas"] != "unconfirmed" {
		t.Fatalf("unexpected seal diagnostic: %s", logs.Bytes())
	}
	for _, field := range []string{"elapsed_ms", "stage_ms", "remaining_at_start_ms"} {
		if value, ok := event[field].(float64); !ok || value < 0 || value > 60_000 {
			t.Fatalf("invalid timing %s: %v", field, event[field])
		}
	}
	if strings.Contains(logs.String(), "private-wal-message") || strings.Contains(logs.String(), request.Digest) || strings.Contains(logs.String(), signed.CloseHandle) {
		t.Fatal("diagnostic exposed private Seal material")
	}
	journal.sealErr = nil
	logs.Reset()
	traceStart := len(fixture.trace)
	recheck := func(context.Context) error {
		fixture.trace = append(fixture.trace, "profile")
		return nil
	}
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes, recheck); err != nil {
		t.Fatal(err)
	}
	if want := []string{"epoch", "seal", "sealed-target", "profile", "epoch"}; !slices.Equal(fixture.trace[traceStart:], want) {
		t.Fatalf("unexpected successful seal sequence: %v", fixture.trace[traceStart:])
	}
	if logs.Len() != 0 {
		t.Fatal("successful Seal emitted a diagnostic")
	}
	if err := c.SealSigned(ctx, request.Digest, signed.CloseHandle, verifier, outcomes, currentProjectionMetadataProfile); !errors.Is(err, walauthority.ErrObservationConflict) {
		t.Fatalf("the successful window sealed a second time: %v", err)
	}
	targetChecks := 0
	for _, step := range fixture.trace {
		if step == "target" {
			targetChecks++
		}
	}
	if targetChecks != 2 || confirmedTarget != 1 {
		t.Fatalf("wrong quota or sealed-target admission count: %v / %d", fixture.trace, confirmedTarget)
	}
	fixture.trace = nil
	fixture.targetErr = status.Error(codes.ResourceExhausted, "request rate limit exceeded")
	if _, err := c.BeginSigned(ctx, request, signer, currentProjectionMetadataProfile); status.Code(err) != codes.ResourceExhausted ||
		!slices.Equal(fixture.trace, []string{"epoch", "target"}) {
		t.Fatalf("exhausted quota lost its status or opened a window: %v, order %v", err, fixture.trace)
	}
	fixture.targetErr = nil
	original := fixture.target
	for _, tc := range []struct {
		name   string
		edit   func(*ioriv1.ControllerTarget)
		absent bool
	}{
		{"pending barrier", func(target *ioriv1.ControllerTarget) { target.Target.Mode = "pending_barrier" }, true},
		{"outdated plan", func(target *ioriv1.ControllerTarget) { target.PlanState = "outdated" }, true},
		{"no workload target", func(target *ioriv1.ControllerTarget) {
			target.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: "another-target"}}
			_, target.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "another-target"}})
		}, true},
		{"no current revision", func(target *ioriv1.ControllerTarget) { target.Target.Revision, target.Current = nil, nil }, true},
		{"incorrect address", func(target *ioriv1.ControllerTarget) {
			target.Target.Mode, target.Target.Address.ProjectId = "pending_barrier", "other-project"
		}, false},
		{"incorrect digest", func(target *ioriv1.ControllerTarget) {
			target.PlanState, target.ProtectedTargetsDigest = "outdated", receiptTestDigest("7")
		}, false},
		{"noncanonical target order", func(target *ioriv1.ControllerTarget) {
			target.PlanState = "outdated"
			target.ProtectedTargets = []*ioriv1.FenceTarget{
				{Kind: "workloads", TargetId: pin.WorkloadTargetID}, {Kind: "jobs", TargetId: "another-target"},
			}
			_, target.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{
				{Kind: "jobs", TargetID: "another-target"}, {Kind: "workloads", TargetID: pin.WorkloadTargetID},
			})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.trace = nil
			fixture.target = proto.Clone(original).(*ioriv1.ControllerTarget)
			tc.edit(fixture.target)
			var rechecked bool
			reply, err := c.BeginSigned(ctx, request, signer, func(context.Context) error {
				rechecked = true
				return nil
			})
			want := walauthority.ErrObservationUnavailable
			if tc.absent {
				want = ErrProjectionMetadataAbsent
			}
			if err != want || rechecked != tc.absent || reply.CloseHandle != "" || len(reply.Openings) != 0 ||
				!slices.Equal(fixture.trace, []string{"epoch", "target"}) {
				t.Fatalf("Begin absence=%t returned %+v, %v, after %v, profile checked=%t", tc.absent, reply, err, fixture.trace, rechecked)
			}
			if tc.absent {
				if _, err := c.BeginSigned(ctx, request, signer, func(context.Context) error {
					return walauthority.ErrObservationConflict
				}); err != walauthority.ErrObservationConflict {
					t.Fatalf("withdrawn profile received a verified absence: %v", err)
				}
				if _, err := c.readTarget(ctx, false); err != walauthority.ErrObservationUnavailable {
					t.Fatalf("loss of a previously installed target returned absence: %v", err)
				}
			}
		})
	}
}

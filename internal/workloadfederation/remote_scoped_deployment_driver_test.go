// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const remoteGuardClosingEffectStep = 3

func TestRemoteScopedDeploymentGuardDriver(t *testing.T) {
	for _, test := range []struct {
		name              string
		effectOnly        bool
		wrongProof        bool
		shortReceipts     bool
		changeResult      bool
		changeVersion     bool
		loseClose         bool
		moveTarget        bool
		expired           bool
		cancelRead        bool
		missingAcceptance bool
		foreignAcceptance bool
		readErr           error
		wantCalls         string
		wantVerdict       ScopedGuardVerdict
		wantErr           error
	}{
		{name: "complete signed observation", wantCalls: "begin read seal ", wantVerdict: ScopedGuardConfirmed},
		{name: "signed Effect only installation", effectOnly: true, wantCalls: "begin ", wantErr: ErrApprovalUnavailable},
		{name: "openings came from another proof", wrongProof: true, wantCalls: "begin ", wantErr: ErrApprovalUnavailable},
		{name: "expired proof", expired: true, wantErr: ErrApprovalUnavailable},
		{name: "incomplete receipts", shortReceipts: true, wantCalls: "begin read ", wantErr: ErrApprovalUnavailable},
		{name: "signed result mutation", changeResult: true, wantCalls: "begin read ", wantErr: ErrApprovalUnavailable},
		{name: "late Effect lacks IAM acceptance", missingAcceptance: true, wantCalls: "begin read seal ", wantErr: ErrApprovalUnavailable},
		{name: "late Effect IAM acceptance names another claim", foreignAcceptance: true, wantCalls: "begin read seal ", wantErr: ErrApprovalUnavailable},
		{name: "confirmed denial", readErr: ErrApprovalDenied, wantCalls: "begin read ", wantVerdict: ScopedGuardDenied},
		{name: "uncertain denial", readErr: errors.Join(ErrApprovalDenied, ErrApprovalUnavailable), wantCalls: "begin read ", wantErr: ErrApprovalUnavailable},
		{name: "cancelled denial", cancelRead: true, readErr: ErrApprovalDenied, wantCalls: "begin read ", wantErr: ErrApprovalUnavailable},
		{name: "changed version", changeVersion: true, wantCalls: "begin read seal ", wantVerdict: ScopedGuardDenied},
		{name: "closing target changed", moveTarget: true, wantCalls: "begin read seal ", wantVerdict: ScopedGuardDenied},
		{name: "failed close overrides changed version", changeVersion: true, loseClose: true, wantCalls: "begin read seal ", wantErr: ErrApprovalUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRemoteGuardFixture(t, test.effectOnly)
			if test.missingAcceptance {
				delete(fixture.journal.accepted, remoteGuardClosingEffectStep)
			}
			if test.foreignAcceptance {
				claim := fixture.journal.accepted[remoteGuardClosingEffectStep]
				claim.Nonce = uuid.New()
				fixture.journal.accepted[remoteGuardClosingEffectStep] = claim
			}
			req, compact := fixture.request, fixture.compact
			if test.wrongProof {
				compact += "x"
			}
			if test.expired {
				req.Deadline = req.StartedAt
			}
			input := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "fixture-oauth-metadata"))
			ctx, cancel := context.WithCancel(input)
			defer cancel()
			var calls string
			remote := remoteGuardCoordinatorStub{
				begin: func(ctx context.Context, proof string) (workloadobservation.GuardOpenings, error) {
					calls += "begin "
					deadline, ok := ctx.Deadline()
					outgoing, _ := metadata.FromOutgoingContext(ctx)
					if proof != compact || !ok || !deadline.Equal(req.Deadline) || len(outgoing) != 0 {
						t.Fatal("opening RPC did not receive the original compact and deadline")
					}
					return fixture.signed, nil
				},
				seal: func(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
					calls += "seal "
					deadline, ok := ctx.Deadline()
					outgoing, _ := metadata.FromOutgoingContext(ctx)
					if handle != fixture.signed.CloseHandle || !slices.Equal(outcomes, fixture.outcomes) ||
						!ok || !deadline.Equal(fixture.deadline) || len(outgoing) != 0 {
						t.Fatal("close RPC did not receive the same signed handle, outcomes and deadline")
					}
					if test.loseClose {
						return false, walauthority.ErrObservationConflict
					}
					accepted, err := fixture.coordinator.SealSigned(ctx, handle, fixture.verifier, outcomes)
					return accepted && !test.moveTarget, err
				},
			}
			driver, err := NewRemoteScopedDeploymentGuardDriver(remote, fixture.verifier,
				func(ctx context.Context, opening workloadobservation.VerifiedGuardOpenings, signed workloadobservation.GuardOpenings, checked workloadgrant.Request, proof string) (
					*DeliveryApproval, []workloadobservation.ObservationOutcome, error,
				) {
					calls += "read "
					deadline, ok := ctx.Deadline()
					if !ok || !deadline.Equal(fixture.deadline) || opening.Len() != len(fixture.outcomes) ||
						opening.Target().Scope.ProtectedTargetsDigest != req.Approval.ProtectedTargetsDigest ||
						signed.CloseHandle != fixture.signed.CloseHandle || !slices.Equal(signed.Openings, fixture.signed.Openings) ||
						proof != compact || !slices.Equal(checked.Keys, req.Keys) ||
						checked.Token != req.Token || checked.Approval != req.Approval || checked.Reference != req.Reference {
						t.Fatal("readback did not receive the locally verified operation and authenticated owner steps")
					}
					checked.Keys[0], signed.Openings[0] = "local-only", ""
					current := &DeliveryApproval{Approval: checked.Approval, Bindings: []workloaddelivery.Binding{
						{Reference: req.Reference, Key: req.Keys[0], Kind: "config", FileName: "endpoint"},
					}}
					if test.changeVersion {
						current.Bindings[0].Reference.Version = "18"
					}
					outcomes := slices.Clone(fixture.outcomes)
					if test.shortReceipts {
						outcomes = outcomes[:1]
					}
					if test.changeResult {
						outcomes[0].ResultDigest = req.Approval.Query.MaterialDigest
					}
					if test.cancelRead {
						cancel()
					}
					return current, outcomes, test.readErr
				})
			if err != nil {
				t.Fatal(err)
			}
			verdict, err := driver(ctx, req, compact)
			if (test.missingAcceptance || test.foreignAcceptance) && (!fixture.journal.checkedAcceptance || fixture.journal.sealed) {
				t.Fatal("Seal did not check and reject the late Effect acceptance")
			}
			if test.wantVerdict == ScopedGuardConfirmed && (!fixture.journal.checkedAcceptance || !fixture.journal.sealed) {
				t.Fatal("confirmed read lacks a Seal that checked both Effect acceptances")
			}
			if calls != test.wantCalls || verdict != test.wantVerdict || err != test.wantErr ||
				req.Keys[0] != "url" || fixture.signed.Openings[0] == "" {
				t.Fatalf("unexpected result: verdict=%d err=%v calls=%q", verdict, err, calls)
			}
		})
	}
}

type remoteGuardFixture struct {
	request     workloadgrant.Request
	compact     string
	deadline    time.Time
	signed      workloadobservation.GuardOpenings
	outcomes    []workloadobservation.ObservationOutcome
	coordinator *workloadobservation.GuardCoordinator
	verifier    *workloadobservation.ObservationOpeningVerifier
	journal     *remoteGuardJournal
}

func newRemoteGuardFixture(t *testing.T, effectOnly bool) remoteGuardFixture {
	t.Helper()
	cfg, req := scopedGuardFixture()
	now := time.Now().UTC().Truncate(time.Millisecond)
	req.StartedAt, req.Deadline = now.Add(-time.Millisecond), now.Add(vaultkv.MaxOperationTime-time.Millisecond)
	scope := req.Approval.Scope
	protected, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: cfg.TargetID}})
	if !ok {
		t.Fatal("invalid target inventory")
	}
	req.Approval.ProtectedTargetsDigest = digest
	compact, signedProof := remoteGuardProof(t, now, req)

	roles := []workloadobservation.ReceiptRole{workloadobservation.ReceiptEffectRole, workloadobservation.ReceiptPlanRole,
		workloadobservation.ReceiptEffectRole, workloadobservation.ReceiptProfileRole, workloadobservation.ReceiptProjectionRole,
		workloadobservation.ReceiptGuardRole}
	effectSteps := []uint16{1, remoteGuardClosingEffectStep}
	if effectOnly {
		roles = roles[:1]
		effectSteps = effectSteps[:1]
	}
	owners := make([]workloadobservation.ReceiptOwner, len(roles))
	signers := make([]*workloadobservation.OwnerReceiptSigner, len(roles))
	steps := make([]workloadobservation.ObservationStep, len(roles))
	selectors := make([]string, len(roles))
	for i, role := range roles {
		owner := workloadobservation.ReceiptOwner{Role: role, Identity: "spiffe://owners.test/" + string(role)}
		owners[i] = owner
		keySeed := byte(i + 1)
		if role == workloadobservation.ReceiptEffectRole {
			keySeed = 1
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{keySeed}, ed25519.SeedSize))
		signer, err := workloadobservation.NewOwnerReceiptSigner(owner, "receipt-key", key)
		if err != nil {
			t.Fatal(err)
		}
		signers[i] = signer
		verifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, "receipt-key", key.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		steps[i].Verifier = verifier
		if i > 0 {
			steps[i].Predecessors = []uint16{uint16(i)}
		}
		selectors[i] = req.Approval.Query.MaterialDigest
	}
	graph, err := workloadobservation.NewObservationGraph(scope.InstallationID, "spiffe://owners.test/guard-caller", steps)
	if err != nil {
		t.Fatal(err)
	}
	journal := &remoteGuardJournal{
		authority: sha256.Sum256([]byte("remote fixture authority")), effectSteps: effectSteps,
		accepted: make(map[uint16]walauthority.ObservationClaim, len(effectSteps)),
	}
	key := workloadfence.Key{InstallationID: scope.InstallationID, OwnerID: "fixture-owner", TargetID: cfg.TargetID, Address: cfg.Address}
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Address: &ioriv1.EnvironmentAddress{
			AccountId: scope.AccountID, ProjectId: scope.ProjectID, ApplicationId: scope.ApplicationID, EnvironmentId: scope.EnvironmentID,
		}, Mode: "active", Generation: 1, Revision: proto.Int64(2)},
		Current:   &ioriv1.SpecSnapshot{Revision: 2, NormalizationVersion: 1, SpecDigest: req.Approval.Query.MaterialDigest},
		PlanState: "usable", ProtectedTargetsDigest: digest,
	}
	for _, item := range protected {
		target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: scope.ClusterID, ComponentID: scope.ComponentID, ControllerID: "fixture-controller",
		Endpoint: req.Endpoint, Slots: 1, Targets: remoteGuardTarget{target: target}, Journal: journal, Graph: graph,
		Selectors: func(workloadobservation.ObservationTarget, workloadobservation.GuardReadScope) ([]string, error) {
			return selectors, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://owners.test/observation-api", KeyID: "opening-key",
		Authority: journal.Authority(), Scope: workloadobservation.ObservationOpeningScopePin{Address: cfg.Address,
			ClusterID: scope.ClusterID, ControllerID: "fixture-controller", WorkloadTargetID: cfg.TargetID, ComponentID: scope.ComponentID}}
	issuerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, ed25519.SeedSize))
	signer, err := workloadobservation.NewObservationOpeningSigner(trust, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadobservation.NewObservationOpeningVerifier(trust, issuerKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	deadline := req.Deadline.Add(-50 * time.Millisecond)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	signed, err := coordinator.BeginSigned(ctx, signedProof, signer)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := make([]workloadobservation.ObservationOutcome, 0, len(steps))
	for i, compact := range signed.Openings {
		step := uint16(i + 1)
		opening, err := verifier.Verify(time.Now(), compact, owners[i], step, selectors[i])
		if err != nil {
			t.Fatal(err)
		}
		var predecessors []workloadobservation.ObservationOutcome
		if i > 0 {
			predecessors = outcomes[i-1 : i]
		}
		reserved, err := opening.Claim(ctx, journal, time.Now(), predecessors)
		if err != nil {
			t.Fatal(err)
		}
		if owners[i].Role == workloadobservation.ReceiptEffectRole {
			// Model the separately persisted post-IAM acceptance before
			// the owner can release its signed physical observation.
			journal.accepted[step] = reserved.Claim
		}
		measurement := reserved.Claim.ClaimedAt
		result := "sha256:" + strings.Repeat("b", 64)
		receipt, err := signers[i].Sign(time.Now(), workloadobservation.OwnerReceipt{
			Slot: reserved.Slot, ResultDigest: result, MeasuredAt: measurement,
		})
		if err != nil {
			t.Fatal(err)
		}
		outcomes = append(outcomes, workloadobservation.ObservationOutcome{
			Claim: reserved.Claim, ResultDigest: result, MeasuredAt: measurement, Receipt: receipt,
		})
	}
	return remoteGuardFixture{
		request: req, compact: compact, deadline: deadline, signed: signed, outcomes: outcomes,
		coordinator: coordinator, verifier: verifier, journal: journal,
	}
}

func remoteGuardProof(t *testing.T, now time.Time, req workloadgrant.Request) (string, workloadgrant.VerifiedSignedMetadata) {
	t.Helper()
	scope := req.Approval.Scope
	cfg := workloadgrant.Config{InstallationID: scope.InstallationID, ClusterID: scope.ClusterID, ProfileID: scope.ProfileID,
		ProfileDigest: scope.ProfileDigest, Audience: "https://guard.test", OAuthIssuer: req.Token.Issuer,
		VaultAudience: req.Token.Audience, Endpoint: req.Endpoint}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{24}, ed25519.SeedSize))
	signer, err := workloadgrant.NewSigner(cfg, vaultgrant.SigningKey{Issuer: "https://delivery.test", KeyID: "proof-key", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signer.Sign(now, req)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(cfg, vaultgrant.RoleKey{Issuer: "https://delivery.test", KeyID: "proof-key",
		Key: key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := verifier.VerifySignedMetadata(now, compact)
	if err != nil {
		t.Fatal(err)
	}
	return compact, metadata
}

type remoteGuardCoordinatorStub struct {
	begin func(context.Context, string) (workloadobservation.GuardOpenings, error)
	seal  func(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error)
}

func (r remoteGuardCoordinatorStub) Begin(ctx context.Context, compact string) (workloadobservation.GuardOpenings, error) {
	return r.begin(ctx, compact)
}

func (r remoteGuardCoordinatorStub) Seal(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
	return r.seal(ctx, handle, outcomes)
}

type remoteGuardTarget struct {
	target *ioriv1.ControllerTarget
}

func (r remoteGuardTarget) BoundController() (string, string) {
	return "fixture-controller", r.target.GetTarget().GetAddress().GetAccountId()
}

func (r remoteGuardTarget) GetTarget(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
	if id != r.target.GetTarget().GetAddress().GetEnvironmentId() {
		return nil, errors.New("unexpected fixture target")
	}
	return r.target, ctx.Err()
}

type remoteGuardJournal struct {
	authority         [sha256.Size]byte
	window            walauthority.ObservationWindow
	effectSteps       []uint16
	accepted          map[uint16]walauthority.ObservationClaim
	checkedAcceptance bool
	sealed            bool
}

func (j *remoteGuardJournal) Authority() [sha256.Size]byte { return j.authority }

func (*remoteGuardJournal) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	return walauthority.ObservationEpoch{}, nil
}

func (j *remoteGuardJournal) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch,
) (walauthority.ObservationWindow, error) {
	j.window = walauthority.ObservationWindow{
		ObservationOpening: openings[0], Authority: j.authority, ID: uuid.New(), AdmissionRevision: 1, LeaseID: 1,
	}
	return j.window, nil
}

func (j *remoteGuardJournal) CheckObservationEpoch(ctx context.Context, window walauthority.ObservationWindow) error {
	if window.ID != j.window.ID {
		return walauthority.ErrObservationConflict
	}
	return ctx.Err()
}

func (*remoteGuardJournal) Claim(_ context.Context, _ walauthority.ObservationWindow, step uint16, binding [sha256.Size]byte,
	_ []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}, nil
}

func (*remoteGuardJournal) SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [sha256.Size]byte) error {
	return errors.New("signed Guard bypassed Effect acceptance")
}

func (j *remoteGuardJournal) SealConfirmedOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, _ [sha256.Size]byte, effectSteps []uint16,
) error {
	if j.sealed || window.ID != j.window.ID || len(claims) != int(j.window.Steps) {
		return walauthority.ErrObservationConflict
	}
	if !slices.Equal(effectSteps, j.effectSteps) {
		return walauthority.ErrObservationInvalid
	}
	j.checkedAcceptance = true
	for _, step := range effectSteps {
		claim := claims[step-1]
		accepted, ok := j.accepted[step]
		if claim.Step != step || !ok || accepted != claim {
			return walauthority.ErrObservationConflict
		}
	}
	j.sealed = true
	return ctx.Err()
}

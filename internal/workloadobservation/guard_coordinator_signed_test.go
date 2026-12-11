// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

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
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (f *guardCoordinatorFixture) Authority() [sha256.Size]byte { return f.window.Authority }

func (f *guardCoordinatorFixture) CheckObservationEpoch(_ context.Context, window walauthority.ObservationWindow) error {
	f.trace = append(f.trace, "epoch")
	want := f.window
	want.Deadline = want.Deadline.UTC()
	if window != want || f.readEpochErr != nil {
		return walauthority.ErrObservationUnavailable
	}
	return nil
}

func (f *guardCoordinatorFixture) SealConfirmedOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [sha256.Size]byte, steps []uint16) error {
	if !slices.Equal(steps, []uint16{1, 4}) {
		return errors.New("signed seal did not require exactly the installed Effect ordinals")
	}
	for _, step := range steps {
		if f.accepted[step] != claims[step-1] {
			f.trace = append(f.trace, "missing-acceptance")
			return walauthority.ErrObservationConflict
		}
	}
	return f.SealOnce(ctx, window, claims, result)
}

func signedGuardFixture(t *testing.T) (*guardCoordinatorFixture, *GuardCoordinator, workloadgrant.Request,
	*ObservationOpeningSigner, *ObservationOpeningVerifier) {
	t.Helper()
	f, c, req := newGuardCoordinatorFixture(t)
	f.steps[3].Verifier, f.signers[3] = f.steps[0].Verifier, f.signers[0]
	graph, err := NewObservationGraph(c.config.Key.InstallationID, c.config.Graph.coordinator, f.steps)
	if err != nil {
		t.Fatal(err)
	}
	c.config.Graph, f.ObservationGraph = graph, graph
	pin := f.scope.Target
	req.Approval.ProtectedTargetsDigest = f.target.GetProtectedTargetsDigest()
	req.Approval.FenceInventoryDigest, req.Approval.ACLDigest = receiptTestDigest("a"), receiptTestDigest("b")
	req.Approval.AuditID, req.Approval.PodOwnerUID, req.Approval.RootControllerUID = uuid.NewString(), uuid.NewString(), uuid.NewString()
	req.Approval.Query = workloadgrant.ApprovalQuery{
		PodName: "test-pod", PodUID: uuid.NewString(), ProfileID: pin.ProfileID,
		LaunchPlanDigest: req.Approval.Scope.LaunchPlanDigest, MaterialDigest: receiptTestDigest("c"),
	}
	req.Approval.Projection = vaultgrant.AppliedProjection{Revision: "9", Digest: receiptTestDigest("d")}
	req.Approval.ProfileTokenAudience, req.Approval.VaultAudience = "profile-audience", "vault-audience"
	req.Approval.ServiceAccountID, req.Approval.ClientID = "workload-account", "workload-client"
	req.Token = vaultgrant.ProtectedToken{
		Issuer: "https://kaname.example", Audience: req.Approval.VaultAudience, Digest: sha256.Sum256([]byte("fixture bearer")),
		Actor: access.Actor{SubjectID: "service_account:" + req.Approval.ServiceAccountID, ClientID: req.Approval.ClientID,
			AccountID: pin.Scope.Address.AccountID, ExpiresAt: req.Deadline.Add(time.Second)},
	}
	trust := ObservationOpeningTrust{Graph: f.ObservationGraph, Issuer: "spiffe://site.test/iori-observation", KeyID: "opening-key",
		Authority: f.Authority(), Scope: ObservationOpeningScopePin{Address: pin.Scope.Address, ClusterID: pin.ClusterID,
			ControllerID: pin.ControllerID, WorkloadTargetID: pin.WorkloadTargetID, ComponentID: pin.ComponentID}}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize))
	signer, err := NewObservationOpeningSigner(trust, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObservationOpeningVerifier(trust, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return f, c, req, signer, verifier
}

func signedGuardMetadata(t *testing.T, now time.Time, req workloadgrant.Request) workloadgrant.VerifiedSignedMetadata {
	t.Helper()
	scope := req.Approval.Scope
	config := workloadgrant.Config{InstallationID: scope.InstallationID, ClusterID: scope.ClusterID,
		ProfileID: scope.ProfileID, ProfileDigest: scope.ProfileDigest, Audience: "https://guard.example",
		OAuthIssuer: req.Token.Issuer, VaultAudience: req.Token.Audience, Endpoint: req.Endpoint}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize))
	signing := vaultgrant.SigningKey{Issuer: "https://delivery.example", KeyID: "proof-key", Key: key}
	signer, err := workloadgrant.NewSigner(config, signing)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signer.Sign(now, req)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(config, vaultgrant.RoleKey{Issuer: signing.Issuer, KeyID: signing.KeyID,
		Key: key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := verifier.VerifySignedMetadata(now, proof)
	if err != nil {
		t.Fatal(err)
	}
	return metadata
}

func TestGuardCoordinatorSignedSealAcrossInstances(t *testing.T) {
	for _, tt := range []struct {
		name      string
		edit      func(*guardCoordinatorFixture)
		want      bool
		wantError error
		late      []string
	}{
		{"native winner", func(*guardCoordinatorFixture) {}, true, nil, []string{"target", "epoch"}},
		{"late target failure", func(f *guardCoordinatorFixture) { f.targetErr = errors.New("authority failed") }, false,
			walauthority.ErrObservationUnavailable, []string{"target"}},
		{"late target moved", func(f *guardCoordinatorFixture) { f.target.Current.NormalizationVersion++ }, false, nil, []string{"target"}},
		{"late epoch moved", func(f *guardCoordinatorFixture) { f.window.AdmissionRevision++ }, false,
			walauthority.ErrObservationUnavailable, []string{"target", "epoch"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, opener, req, signer, verifier := signedGuardFixture(t)
			metadata := signedGuardMetadata(t, f.journal.now, req)
			batch, err := opener.BeginSigned(t.Context(), metadata, signer)
			if err != nil {
				t.Fatal(err)
			}
			view, err := verifier.VerifyGuardOpeningsForRequest(f.journal.now, batch, req, metadata.ProofDigest())
			if err != nil || view.Len() != len(f.signers) || !view.Deadline().Equal(f.deadline) ||
				view.Target().Scope.ProtectedTargetsDigest != req.Approval.ProtectedTargetsDigest {
				t.Fatalf("cannot verify opened window: %v", err)
			}
			for i, signer := range f.signers {
				step, ok := view.Step(uint16(i + 1))
				if !ok || step.Owner() != signer.owner {
					t.Fatal("view lost an installed recipient")
				}
			}
			f.bound = view.bound
			one, two := f.claim(t, 1), f.claim(t, 2)
			three := f.claim(t, 3, one, two)
			four := f.claim(t, 4, three)
			outcomes := []ObservationOutcome{one, two, three, four}
			if err := view.VerifyOutcomes(f.journal.now, outcomes); err != nil {
				t.Fatal(err)
			}
			if err := view.VerifyOutcomes(f.journal.now, []ObservationOutcome{one, two, two, four}); err != walauthority.ErrObservationInvalid {
				t.Fatal("guard accepted a duplicate step in place of a predecessor")
			}
			closer, err := NewGuardCoordinator(opener.config)
			if err != nil {
				t.Fatal(err)
			}
			closer.now = opener.now
			f.accepted = map[uint16]walauthority.ObservationClaim{1: one.Claim}
			if closed, err := closer.SealSigned(t.Context(), batch.CloseHandle, verifier, outcomes); closed ||
				err != walauthority.ErrObservationConflict || f.journal.sealed ||
				!slices.Equal(f.trace, []string{"epoch", "target", "begin", "missing-acceptance"}) {
				t.Fatalf("an Effect receipt without late acceptance reached the closing target: %v, %v, %v", closed, err, f.trace)
			}
			f.accepted[4] = four.Claim
			tt.edit(f)
			got, err := closer.SealSigned(t.Context(), batch.CloseHandle, verifier, outcomes)
			wantTrace := append([]string{"epoch", "target", "begin", "missing-acceptance", "seal"}, tt.late...)
			if got != tt.want || err != tt.wantError || !slices.Equal(f.trace, wantTrace) {
				t.Fatalf("sealed=%v err=%v trace=%v", got, err, f.trace)
			}
			if got, err := closer.SealSigned(t.Context(), batch.CloseHandle, verifier, outcomes); got ||
				err != walauthority.ErrObservationConflict || !slices.Equal(f.trace, append(wantTrace, "seal")) {
				t.Fatalf("repeated close reached the late authority checks: %v, %v, %v", got, err, f.trace)
			}
		})
	}
}

func TestGuardCoordinatorSignedRequiresCurrentProofPins(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*workloadgrant.Approval)
	}{
		{"generation", func(a *workloadgrant.Approval) { a.Scope.AssignmentGeneration = "200" }},
		{"revision", func(a *workloadgrant.Approval) { a.Scope.Revision = "200" }},
		{"inventory", func(a *workloadgrant.Approval) { a.ProtectedTargetsDigest = receiptTestDigest("1") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, coordinator, req, signer, _ := signedGuardFixture(t)
			tt.edit(&req.Approval)
			if opened, err := coordinator.BeginSigned(t.Context(), signedGuardMetadata(t, f.journal.now, req), signer); opened.CloseHandle != "" ||
				err != walauthority.ErrObservationInvalid || !slices.Equal(f.trace, []string{"epoch", "target"}) {
				t.Fatalf("opening used a mismatched proof head: %v, %v", err, f.trace)
			}
		})
	}
}

func TestGuardCoordinatorSignedRenderRejectsLateRouteChange(t *testing.T) {
	f, coordinator, req, signer, verifier := signedGuardFixture(t)
	coordinator.config.RenderTarget = true
	declaration := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "web", Kind: "web", Image: "registry.site.test/apps/web@sha256:" + strings.Repeat("a", 64),
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/ready"},
		Route: &ioriv1.ExternalRef{Id: "live-route", Version: "current"},
	}}}
	canonical, err := spec.NormalizeV1(declaration, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	f.target.Current.Spec = declaration
	f.target.Current.SpecDigest = canonical.Digest
	f.target.Current.NormalizationVersion = spec.Version3
	f.target.RouteRetirements = []*ioriv1.RouteRetirement{{
		Ref: &ioriv1.ExternalRef{Id: "old-route", Version: "prior"}, RemovedAtRevision: 6,
	}}
	metadata := signedGuardMetadata(t, f.journal.now, req)
	batch, err := coordinator.BeginSigned(t.Context(), metadata, signer)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := verifier.VerifyGuardOpenings(f.journal.now, batch, metadata)
	retirements := opened.RenderTarget().GetRouteRetirements()
	if err != nil || opened.Target().RenderTargetDigest == "" ||
		len(retirements) != 1 || retirements[0].GetRef().GetVersion() != "prior" {
		t.Fatalf("opening did not bind the render envelope: %v", err)
	}
	tampered := batch
	tampered.RenderTarget = bytes.Clone(batch.RenderTarget)
	tampered.RenderTarget[0] ^= 1
	if _, err := verifier.VerifyGuardOpenings(f.journal.now, tampered, metadata); !errors.Is(err, ErrObservationOpening) {
		t.Fatalf("tampered envelope matched the signed window: %v", err)
	}
	f.bound = opened.bound
	one, two := f.claim(t, 1), f.claim(t, 2)
	three := f.claim(t, 3, one, two)
	four := f.claim(t, 4, three)
	f.accepted = map[uint16]walauthority.ObservationClaim{1: one.Claim, 4: four.Claim}
	f.target.RouteRetirements[0].Ref.Version = "changed"
	if ok, err := coordinator.SealSigned(t.Context(), batch.CloseHandle, verifier, []ObservationOutcome{one, two, three, four}); ok || err != nil {
		t.Fatalf("same revision with changed route retirement closed as current: %t, %v", ok, err)
	}
}

func TestGuardCoordinatorSignedRejectsHandleAndOpeningSubstitution(t *testing.T) {
	f, coordinator, req, signer, verifier := signedGuardFixture(t)
	now := f.journal.now
	metadata := signedGuardMetadata(t, now, req)
	first, err := coordinator.BeginSigned(t.Context(), metadata, signer)
	if err != nil {
		t.Fatal(err)
	}
	second, err := coordinator.BeginSigned(t.Context(), metadata, signer)
	if err != nil {
		t.Fatal(err)
	}
	trace := slices.Clone(f.trace)
	for _, handle := range []string{first.Openings[0], first.CloseHandle + "x"} {
		if accepted, err := coordinator.SealSigned(t.Context(), handle, verifier, nil); accepted || err != walauthority.ErrObservationInvalid {
			t.Fatalf("accepted wrong close wire: %v", err)
		}
	}
	if _, err := verifier.Verify(now, first.CloseHandle, f.signers[0].owner, 1, f.selectors[0]); err != ErrObservationOpening {
		t.Fatal("close handle accepted as an owner opening")
	}
	if _, err := verifier.VerifyGuardOpeningsForRequest(now, first, req, receiptTestDigest("e")); err != ErrObservationOpening {
		t.Fatal("guard accepted another proof digest")
	}
	req.Keys = []string{"other"}
	if _, err := verifier.VerifyGuardOpeningsForRequest(now, first, req, metadata.ProofDigest()); err != ErrObservationOpening {
		t.Fatal("guard accepted openings for another selected key list")
	}
	mixed := first
	mixed.Openings = slices.Clone(first.Openings)
	mixed.Openings[0] = second.Openings[0]
	if _, err := verifier.VerifyGuardOpenings(now, mixed, metadata); err != ErrObservationOpening {
		t.Fatal("guard accepted a valid owner opening from another window")
	}
	var claims observationOpeningClaims
	decoded, ok := jwsv1.DecodeBounded(first.CloseHandle, guardObservationCloseType, maxObservationOpeningSize, &claims)
	if !ok || bytes.Contains(decoded.Payload, []byte(req.Token.Actor.SubjectID)) ||
		bytes.Contains(decoded.Payload, []byte(openingMaterialDigest(req.Token.Digest))) {
		t.Fatal("close handle carries workload credentials")
	}
	f.journal.now = f.deadline
	if accepted, err := coordinator.SealSigned(t.Context(), first.CloseHandle, verifier, nil); accepted ||
		err != walauthority.ErrObservationUnavailable || !slices.Equal(f.trace, trace) {
		t.Fatalf("expired or forged handle reached the journal: %v, %v", err, f.trace)
	}
}

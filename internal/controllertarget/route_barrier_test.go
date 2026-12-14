// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRouteOpeningRequiresExactPublishedMixedBarrier(t *testing.T) {
	authority, source, scope, fence, inventory := routeAuthorityFixture(t)
	workload := store.FenceTarget{Kind: "workloads", TargetID: "workload-owner"}
	inventory, fence.TargetsDigest, _ = store.CanonicalFenceTargets(append(inventory, workload))
	target := source.reply
	target.ProtectedTargetsDigest = fence.TargetsDigest
	target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: workload.Kind, TargetId: workload.TargetID})
	target.TrustedBuildState = &ioriv1.TrustedBuildState{
		Mode: "base", Generation: 2, AssignmentGeneration: fence.Generation, TransitionOpen: proto.Bool(false),
		Transition: &ioriv1.TrustedBuildTransition{
			PreviousPolicy: &ioriv1.TrustedBuildPolicyEpoch{PolicyId: "build", PolicyRevision: "v1",
				PolicyDigest: fence.TargetsDigest, Generation: 1},
			NextPolicy:                      &ioriv1.TrustedBuildPolicyEpoch{Generation: 2},
			PredecessorAssignmentGeneration: fence.Generation - 1,
			SuccessorAssignmentGeneration:   fence.Generation,
			Revision:                        fence.Revision,
			ProtectedTargetsDigest:          fence.TargetsDigest,
			ControllerSubjectId:             fence.ControllerID,
			AssignmentOperationId:           "ior-assignment",
		},
	}
	intent, err := publishedTransition(target, scope.InstallationID, scope.Address, fence.ControllerID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 15, 25, 0, 0, time.UTC)
	closed := routeledger.ClosedFence{Fence: fence, ClosedAt: now.Add(-3 * time.Second), EvidenceRef: "close-routes"}
	pinExpiry := now.Add(299 * time.Second)
	const operationID = "ior-activation"
	mixed := routeledger.BarrierSubmission{ObservedAt: now.Add(-2 * time.Second)}
	ordinary, mixedProofs := routeOpeningProofs(t, now, closed, mixed.ObservedAt, *intent, inventory)
	authority.transition = mixedProofs.verifier
	mixed.Proofs = mixedProofs.proofs
	digest, err := fenceproof.ActivationBundleDigest(*intent, operationID, mixed.ObservedAt, mixed.Proofs)
	if err != nil {
		t.Fatal(err)
	}
	target.ActiveTrustedBuildBarrier = &ioriv1.TrustedBuildBarrierActivation{
		OperationId: operationID, BundleDigest: digest, ExpiresAt: timestamppb.New(pinExpiry),
	}

	permit, err := authority.AuthorizeRouteOpening(t.Context(), scope, closed, now, mixed, ordinary.verifier)
	if err != nil || permit.BarrierDigest != digest || !permit.ExpiresAt.Equal(pinExpiry) || permit.Fence != fence || permit.Scope != scope {
		t.Fatalf("mixed route opening = %+v, %v", permit, err)
	}
	if _, err := authority.AuthorizeOpenRouteFence(t.Context(), scope, fence, digest); err != nil {
		t.Fatalf("read accepted route opening: %v", err)
	}
	if _, err := authority.AuthorizeOpenRouteFence(t.Context(), scope, fence, fence.TargetsDigest); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("read differently opened route: %v", err)
	}
	fusedAuthority := *authority
	reader := &countedRouteTargetReader{TargetReader: source}
	fusedAuthority.targets = reader
	command := routeledger.DeclarationIntent{Scope: scope, Fence: fence, Action: routeledger.DeclareRoute}
	if _, err := fusedAuthority.AuthorizeVerifiedPoolWrite(t.Context(), command, digest); err != nil || reader.reads != 1 {
		t.Fatalf("open barrier and declaration in one target read: %v, reads %d", err, reader.reads)
	}
	if _, err := fusedAuthority.AuthorizeVerifiedPoolWrite(t.Context(), command, fence.TargetsDigest); !errors.Is(err, routeledger.ErrStale) || reader.reads != 2 {
		t.Fatalf("pool write with different barrier: %v, reads %d", err, reader.reads)
	}
	missingPin := *source
	missingPin.reply = proto.CloneOf(target)
	missingPin.reply.ActiveTrustedBuildBarrier = nil
	reader.TargetReader = &missingPin
	if _, err := fusedAuthority.AuthorizeVerifiedPoolWrite(t.Context(), command, digest); !errors.Is(err, routeledger.ErrUnavailable) || reader.reads != 3 {
		t.Fatalf("pool write with unconfirmed release barrier: %v, reads %d", err, reader.reads)
	}

	type scenario struct {
		authority  RouteAuthority
		target     *ioriv1.ControllerTarget
		checkpoint routeledger.ClosedFence
		measuredAt time.Time
		submission routeledger.BarrierSubmission
	}
	for _, tc := range []struct {
		name   string
		err    error
		change func(*scenario)
	}{
		{"missing pin", routeledger.ErrUnavailable, func(s *scenario) {
			s.target.ActiveTrustedBuildBarrier = nil
		}},
		{"incomplete current inventory", routeledger.ErrUnavailable, func(s *scenario) {
			s.target.ProtectedTargets = s.target.ProtectedTargets[:2]
		}},
		{"different local checkpoint", routeledger.ErrInvalid, func(s *scenario) {
			s.checkpoint.EvidenceRef = "another-closed-interval"
		}},
		{"ordinary proof substitute", routeledger.ErrInvalid, func(s *scenario) {
			s.submission.Proofs = ordinary.proofs
		}},
		{"different stored deadline", routeledger.ErrInvalid, func(s *scenario) {
			s.target.ActiveTrustedBuildBarrier.ExpiresAt = timestamppb.New(pinExpiry.Add(time.Second))
		}},
		{"expired", routeledger.ErrStale, func(s *scenario) {
			s.measuredAt = pinExpiry
		}},
		{"unconfigured transition trust", routeledger.ErrUnavailable, func(s *scenario) {
			s.authority.transition = nil
		}},
		{"changed pin during verification", routeledger.ErrStale, func(s *scenario) {
			readback := proto.CloneOf(s.target)
			readback.ActiveTrustedBuildBarrier.BundleDigest = fence.TargetsDigest
			s.authority.targets = &routeOpeningTargetReader{TargetReader: s.authority.targets, readback: readback}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sourceCopy := *source
			sourceCopy.reply = proto.CloneOf(target)
			s := scenario{
				authority: *authority, target: sourceCopy.reply, checkpoint: closed, measuredAt: now, submission: mixed,
			}
			s.authority.targets = &sourceCopy
			tc.change(&s)
			permit, err := s.authority.AuthorizeRouteOpening(t.Context(), scope, s.checkpoint, s.measuredAt, s.submission, ordinary.verifier)
			if !errors.Is(err, tc.err) || permit != (routeledger.OpeningPermit{}) {
				t.Fatalf("route opening = %+v, %v, want %v", permit, err, tc.err)
			}
		})
	}

	target.TrustedBuildState, target.ActiveTrustedBuildBarrier = nil, nil
	ordinarySubmission := routeledger.BarrierSubmission{ObservedAt: mixed.ObservedAt, Proofs: ordinary.proofs}
	permit, err = authority.AuthorizeRouteOpening(t.Context(), scope, closed, now, ordinarySubmission, ordinary.verifier)
	if err != nil || !permit.ExpiresAt.Equal(pinExpiry) || !digestPattern.MatchString(permit.BarrierDigest) || permit.BarrierDigest == digest {
		t.Fatalf("ordinary route opening = %+v, %v", permit, err)
	}
}

type routeOpeningTargetReader struct {
	TargetReader
	readback *ioriv1.ControllerTarget
	read     bool
}

func (r *routeOpeningTargetReader) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if r.read {
		return r.readback, nil
	}
	r.read = true
	return r.TargetReader.GetTarget(ctx, environmentID)
}

type routeOrdinaryProofs struct {
	verifier *fenceproof.Verifier
	proofs   []fenceproof.Proof
}

type routeMixedProofs struct {
	verifier *fenceproof.TransitionVerifier
	proofs   []fenceproof.Proof
}

func routeOpeningProofs(t *testing.T, now time.Time, closed routeledger.ClosedFence, observedAt time.Time,
	intent fenceproof.TransitionIntent, inventory []store.FenceTarget) (routeOrdinaryProofs, routeMixedProofs) {
	t.Helper()
	const audience = "route-opening"
	var ordinary routeOrdinaryProofs
	var mixed routeMixedProofs
	var ordinaryKeys, transitionKeys []fenceproof.TrustedKey
	for i, owner := range inventory {
		scope := fenceproof.Scope{Kind: owner.Kind, TargetID: owner.TargetID, Mechanism: routeledger.FenceMechanism}
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		key := fenceproof.TrustedKey{Issuer: owner.Kind, KeyID: "ordinary", PublicKey: private.Public().(ed25519.PublicKey),
			Scopes: []fenceproof.Scope{scope}}
		ordinaryKeys = append(ordinaryKeys, key)
		attempt := fenceproof.Attempt{Address: intent.Address, Generation: intent.SuccessorGeneration, Revision: intent.DesiredRevision,
			TargetsDigest: intent.TargetsDigest, RequestedAt: closed.ClosedAt, ObservedAt: observedAt,
			Kind: owner.Kind, TargetID: owner.TargetID, Mechanism: scope.Mechanism, EvidenceRef: "close-" + owner.Kind}
		signer, err := fenceproof.NewSigner(audience, key.Issuer, key.KeyID, private, key.Scopes)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signer.Sign(now.Add(-time.Second), attempt)
		if err != nil {
			t.Fatal(err)
		}
		proof := fenceproof.Proof{Target: owner, Mechanism: scope.Mechanism, EvidenceRef: attempt.EvidenceRef, Attestation: raw}
		ordinary.proofs = append(ordinary.proofs, proof)
		if owner.Kind != "routes" {
			private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 4)}, ed25519.SeedSize))
			key.KeyID = "transition"
			key.PublicKey = private.Public().(ed25519.PublicKey)
			transitionKeys = append(transitionKeys, key)
			signer, err := fenceproof.NewTransitionSigner(intent.InstallationID, audience, key.Issuer, key.KeyID, private, key.Scopes)
			if err != nil {
				t.Fatal(err)
			}
			proof.Attestation, err = signer.Sign(now, intent, attempt)
			if err != nil {
				t.Fatal(err)
			}
		}
		mixed.proofs = append(mixed.proofs, proof)
	}
	var err error
	ordinary.verifier, err = fenceproof.NewVerifier(audience, ordinaryKeys)
	if err != nil {
		t.Fatal(err)
	}
	mixed.verifier, err = fenceproof.NewTransitionVerifier(intent.InstallationID, audience, transitionKeys)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(mixed.proofs)
	return ordinary, mixed
}

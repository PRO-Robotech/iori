// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPublishedTransitionOpeningRequiresAcceptedFreshMixedBarrier(t *testing.T) {
	now := time.Date(2026, time.December, 8, 15, 25, 0, 0, time.UTC)
	const audience = "mixed-opening"
	_, target, gate, _, _ := jobAuthorityFixture(t)
	legacyRoute := store.FenceTarget{Kind: "routes", TargetID: "edge"}
	inventory := []store.FenceTarget{
		{Kind: "jobs", TargetID: gate.Scope.TargetID}, {Kind: "workloads", TargetID: "pods"}, legacyRoute,
	}
	_, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok {
		t.Fatal("invalid test inventory")
	}
	gate.Pair.TargetsDigest = digest
	target.ProtectedTargetsDigest = digest
	target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: legacyRoute.Kind, TargetId: legacyRoute.TargetID})
	target.Target.Mode = "active"
	policy := target.TrustedBuildState
	policy.Mode, policy.Generation, policy.TransitionOpen = "base", 2, proto.Bool(false)
	policy.Transition = jobTransitionMessage(gate)
	policy.Transition.PreviousPolicy, policy.Transition.NextPolicy = policy.Transition.NextPolicy,
		&ioriv1.TrustedBuildPolicyEpoch{Generation: policy.Generation}

	intent, err := publishedTransition(target, gate.Scope.InstallationID, gate.Scope.Address, gate.ControllerID)
	if err != nil {
		t.Fatal(err)
	}
	request := transitionOpeningRequest{
		target: target, installation: gate.Scope.InstallationID, address: gate.Scope.Address, controller: gate.ControllerID,
		observedAt: now.Add(-2 * time.Second),
		activation: transitionActivation{operationID: "ior-00000000000000003"},
		checkpoint: transitionOpeningCheckpoint{target: inventory[0], closedAt: now.Add(-3 * time.Second), measuredAt: now,
			matchesEvidence: func(ref string) bool { return ref == "close-jobs" }},
	}

	var legacyKeys, transitionKeys []fenceproof.TrustedKey
	for i, owner := range inventory {
		scope := fenceproof.Scope{Kind: owner.Kind, TargetID: owner.TargetID, Mechanism: "fenced_at_owner"}
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		key := fenceproof.TrustedKey{Issuer: owner.Kind, KeyID: "key-1", PublicKey: private.Public().(ed25519.PublicKey),
			Scopes: []fenceproof.Scope{scope}}
		attempt := fenceproof.Attempt{Address: intent.Address, Generation: intent.SuccessorGeneration, Revision: intent.DesiredRevision,
			TargetsDigest: intent.TargetsDigest, RequestedAt: request.checkpoint.closedAt, ObservedAt: request.observedAt,
			Kind: owner.Kind, TargetID: owner.TargetID, Mechanism: scope.Mechanism, EvidenceRef: "close-" + owner.Kind}
		var raw string
		if owner == legacyRoute {
			legacyKeys = append(legacyKeys, key)
			signer, err := fenceproof.NewSigner(audience, key.Issuer, key.KeyID, private, key.Scopes)
			if err != nil {
				t.Fatal(err)
			}
			raw, err = signer.Sign(now.Add(-time.Second), attempt)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			transitionKeys = append(transitionKeys, key)
			signer, err := fenceproof.NewTransitionSigner(intent.InstallationID, audience, key.Issuer, key.KeyID, private, key.Scopes)
			if err != nil {
				t.Fatal(err)
			}
			raw, err = signer.Sign(now, *intent, attempt)
			if err != nil {
				t.Fatal(err)
			}
		}
		request.proofs = append(request.proofs, fenceproof.Proof{Target: owner, Mechanism: scope.Mechanism,
			EvidenceRef: attempt.EvidenceRef, Attestation: raw})
	}
	ordinary, err := fenceproof.NewVerifier(audience, legacyKeys)
	if err != nil {
		t.Fatal(err)
	}
	transition, err := fenceproof.NewTransitionVerifier(intent.InstallationID, audience, transitionKeys)
	if err != nil {
		t.Fatal(err)
	}
	request.activation.bundleDigest, err = fenceproof.ActivationBundleDigest(*intent, request.activation.operationID, request.observedAt, request.proofs)
	if err != nil {
		t.Fatal(err)
	}
	wantExpiry := now.Add(299 * time.Second)
	accepted, err := verifyPublishedTransitionBarrier(now, request, ordinary, transition)
	if err != nil || accepted.intent != *intent || accepted.bundleDigest != request.activation.bundleDigest ||
		!accepted.expiresAt.Equal(wantExpiry) {
		t.Fatalf("mixed opening authorization = %+v, %v", accepted, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*transitionOpeningRequest, *time.Time)
	}{
		{"another activation receipt", func(r *transitionOpeningRequest, _ *time.Time) { r.activation.operationID = "ior-other" }},
		{"absent accepted pin", func(r *transitionOpeningRequest, _ *time.Time) { r.activation.bundleDigest = "" }},
		{"another transition revision", func(r *transitionOpeningRequest, _ *time.Time) {
			r.target.Target.Revision = proto.Int64(gate.Pair.Revision + 1)
		}},
		{"wrong published epoch", func(r *transitionOpeningRequest, _ *time.Time) { r.target.TrustedBuildState.Generation++ }},
		{"another pending transition", func(r *transitionOpeningRequest, _ *time.Time) {
			r.target.TrustedBuildState.TransitionOpen = proto.Bool(true)
		}},
		{"pending assignment", func(r *transitionOpeningRequest, _ *time.Time) { r.target.Target.Mode = "pending_barrier" }},
		{"incomplete current inventory", func(r *transitionOpeningRequest, _ *time.Time) {
			r.target.ProtectedTargets = r.target.ProtectedTargets[:1]
		}},
		{"wrong closed checkpoint", func(r *transitionOpeningRequest, _ *time.Time) {
			r.checkpoint.matchesEvidence = func(string) bool { return false }
		}},
		{"checkpoint too late", func(r *transitionOpeningRequest, _ *time.Time) {
			r.checkpoint.closedAt = r.observedAt.Add(time.Millisecond)
		}},
		{"measurement too early", func(r *transitionOpeningRequest, _ *time.Time) {
			r.checkpoint.measuredAt = r.observedAt.Add(-time.Millisecond)
		}},
		{"expired ordinary proof", func(_ *transitionOpeningRequest, t *time.Time) { *t = wantExpiry }},
		{"forged proof with matching archive digest", func(r *transitionOpeningRequest, _ *time.Time) {
			r.proofs[0].Attestation = r.proofs[1].Attestation
			r.activation.bundleDigest, _ = fenceproof.ActivationBundleDigest(*intent, r.activation.operationID, r.observedAt, r.proofs)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited, at := request, now
			edited.target, edited.proofs = proto.CloneOf(target), slices.Clone(request.proofs)
			tc.edit(&edited, &at)
			if opened, err := verifyPublishedTransitionBarrier(at, edited, ordinary, transition); opened != (verifiedTransitionOpening{}) ||
				!errors.Is(err, fenceproof.ErrEvidenceInvalid) {
				t.Fatalf("inexact opening authorization = %+v, %v", opened, err)
			}
		})
	}
}

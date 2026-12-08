// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	workloadProof = iota
	jobProof
	routeProof
)

type cutoverBarrier struct {
	now        time.Time
	expected   fenceproof.Barrier
	intent     fenceproof.TransitionIntent
	proofs     []fenceproof.Proof
	legacy     []fenceproof.Proof
	private    []ed25519.PrivateKey
	keys       []fenceproof.TrustedKey
	ordinary   *fenceproof.Verifier
	transition *fenceproof.TransitionVerifier
}

func mixedBarrier(t *testing.T) cutoverBarrier {
	t.Helper()
	targets := []store.FenceTarget{
		workloadProof: {Kind: "workloads", TargetID: "kube-test"},
		jobProof:      {Kind: "jobs", TargetID: "jobs-test"},
		routeProof:    {Kind: "routes", TargetID: "edge-test"},
	}
	_, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	intent := cutoverIntent()
	intent.TargetsDigest = digest
	scope := fenceproof.Scope{Kind: "workloads", TargetID: "kube-test", Mechanism: "fenced_at_owner"}
	now, initial := cutoverObservation(intent, scope)
	b := cutoverBarrier{
		now: now, intent: intent,
		expected: fenceproof.Barrier{
			Address: intent.Address, Generation: intent.SuccessorGeneration, Revision: intent.DesiredRevision,
			TargetsDigest: digest, ObservedAt: initial.ObservedAt, RequestedAt: initial.RequestedAt, Targets: targets,
		},
	}
	for i, target := range targets {
		mechanism := "fenced_at_owner"
		if target.Kind == "routes" {
			mechanism = "previous_writer_stopped"
		}
		scope := fenceproof.Scope{Kind: target.Kind, TargetID: target.TargetID, Mechanism: mechanism}
		scopes := []fenceproof.Scope{scope}
		private := testKey(byte(i) + 1)
		key := fenceproof.TrustedKey{
			Issuer: "fixture-owner", KeyID: target.TargetID + "-key", PublicKey: private.Public().(ed25519.PublicKey), Scopes: scopes,
		}
		b.private = append(b.private, private)
		b.keys = append(b.keys, key)

		legacy, err := fenceproof.NewSigner(audience, key.Issuer, key.KeyID, private, scopes)
		if err != nil {
			t.Fatal(err)
		}
		_, attempt := cutoverObservation(intent, scope)
		raw, err := legacy.Sign(now, attempt)
		if err != nil {
			t.Fatal(err)
		}
		proof := fenceproof.Proof{Target: target, Mechanism: mechanism, EvidenceRef: attempt.EvidenceRef, Attestation: raw}
		b.legacy = append(b.legacy, proof)
		if target.Kind != "routes" {
			signer, err := fenceproof.NewTransitionSigner(intent.InstallationID, audience, key.Issuer, key.KeyID, private, scopes)
			if err != nil {
				t.Fatal(err)
			}
			proof.Attestation, err = signer.Sign(now, intent, attempt)
			if err != nil {
				t.Fatal(err)
			}
		}
		b.proofs = append(b.proofs, proof)
	}
	b.ordinary = newVerifier(t, b.keys...)
	var err error
	b.transition, err = fenceproof.NewTransitionVerifier(intent.InstallationID, audience, b.keys[:routeProof])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyTrustedBuildBarrierReturnsTypedProofsInSubmissionOrder(t *testing.T) {
	b := mixedBarrier(t)
	digest, err := b.intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(b.proofs)
	slices.Reverse(b.keys)
	verified, err := b.transition.VerifyBarrier(b.now, b.expected, b.intent, b.ordinary, b.proofs)
	if err != nil || len(verified) != len(b.proofs) {
		t.Fatalf("VerifyBarrier returned %d proofs (%v)", len(verified), err)
	}
	for i, result := range verified {
		proofType, boundDigest := fenceproof.TransitionType, digest
		if b.proofs[i].Target.Kind == "routes" {
			proofType, boundDigest = fenceproof.Type, ""
		}
		if result.Type != proofType || result.TransitionDigest != boundDigest || result.JTI == "" ||
			result.Issuer != b.keys[i].Issuer || result.KeyID != b.keys[i].KeyID ||
			!result.ExpiresAt.Equal(b.now.Add(5*time.Minute)) {
			t.Fatalf("verified proof %d = %+v", i, result)
		}
	}
}

func TestVerifyTrustedBuildBarrierRequiresTheProfileForEachTarget(t *testing.T) {
	b := mixedBarrier(t)
	for _, index := range []int{workloadProof, jobProof} {
		t.Run("legacy "+b.proofs[index].Target.Kind, func(t *testing.T) {
			legacy := b.legacy[index]
			_, attempt := cutoverObservation(b.intent, b.keys[index].Scopes[0])
			if _, err := b.ordinary.Verify(legacy.Attestation, b.now, attempt); err != nil {
				t.Fatalf("substituted proof must be valid v1 under the ordinary owner key: %v", err)
			}
			changed := b
			changed.proofs = slices.Clone(b.proofs)
			changed.proofs[index] = legacy
			rejectMixedBarrier(t, changed)
		})
	}

	route := b.legacy[routeProof]
	digest, err := b.intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(route.Attestation, ".")
	if len(parts) != 3 {
		t.Fatal("fixture signer did not return a compact proof")
	}
	rawHeader, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	rawClaims, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	header, claims := decodeObject(t, rawHeader), decodeObject(t, rawClaims)
	header["typ"], claims["sv"], claims["transitionDigest"] = fenceproof.TransitionType, 2, digest
	route.Attestation = sign(b.private[routeProof], canonical(t, header), canonical(t, claims))
	b.proofs[routeProof] = route
	rejectMixedBarrier(t, b)
}

func TestVerifyTrustedBuildBarrierRejectsIncompleteMismatchedOrStaleEvidence(t *testing.T) {
	b := mixedBarrier(t)
	for _, test := range []struct {
		name string
		edit func(*cutoverBarrier)
	}{
		{"missing workload proof", func(b *cutoverBarrier) { b.proofs = b.proofs[1:] }},
		{"missing Job proof", func(b *cutoverBarrier) { b.proofs = slices.Delete(b.proofs, jobProof, jobProof+1) }},
		{"missing route proof", func(b *cutoverBarrier) { b.proofs = b.proofs[:routeProof] }},
		{"extra proof", func(b *cutoverBarrier) { b.proofs = append(b.proofs, b.proofs[routeProof]) }},
		{"duplicate target", func(b *cutoverBarrier) { b.proofs[jobProof] = b.proofs[workloadProof] }},
		{"shortened inventory with full digest", func(b *cutoverBarrier) {
			b.expected.Targets, b.proofs = b.expected.Targets[:routeProof], b.proofs[:routeProof]
		}},
		{"different bound successor", func(b *cutoverBarrier) { b.expected.Generation++ }},
		{"different bound operation", func(b *cutoverBarrier) { b.intent.AssignmentOperationID += "a" }},
		{"different bound policy", func(b *cutoverBarrier) { b.intent.NextPolicy.Revision = "p3" }},
		{"different installation", func(b *cutoverBarrier) { b.intent.InstallationID = "install-b" }},
		{"different physical target in signed scope", func(b *cutoverBarrier) {
			b.proofs[workloadProof].Attestation = changeBarrierClaims(t, b.private[workloadProof], b.proofs[workloadProof].Attestation,
				func(c map[string]any) { c["target"] = map[string]any{"kind": "workloads", "targetId": "other-slot"} })
		}},
		{"different physical checkpoint", func(b *cutoverBarrier) { b.proofs[jobProof].EvidenceRef = "other-checkpoint" }},
		{"observation before request", func(b *cutoverBarrier) { b.expected.RequestedAt = b.expected.ObservedAt.Add(time.Millisecond) }},
		{"observation beyond clock tolerance", func(b *cutoverBarrier) {
			b.now = b.expected.ObservedAt.Add(-5*time.Second - time.Nanosecond)
		}},
		{"physical proof expired at verification", func(b *cutoverBarrier) { shortenMixedProof(t, b, workloadProof) }},
		{"ordinary proof expired at verification", func(b *cutoverBarrier) { shortenMixedProof(t, b, routeProof) }},
		{"route without ordinary key pins", func(b *cutoverBarrier) { b.ordinary = nil }},
		{"route proof from a different audience", func(b *cutoverBarrier) {
			var err error
			b.ordinary, err = fenceproof.NewVerifier("other-audience", b.keys)
			if err != nil {
				t.Fatal(err)
			}
			scope := b.keys[routeProof].Scopes[0]
			signer, err := fenceproof.NewSigner("other-audience", b.keys[routeProof].Issuer, b.keys[routeProof].KeyID, b.private[routeProof], []fenceproof.Scope{scope})
			if err != nil {
				t.Fatal(err)
			}
			_, attempt := cutoverObservation(b.intent, scope)
			b.proofs[routeProof].Attestation, err = signer.Sign(b.now, attempt)
			if err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := b
			changed.expected.Targets = slices.Clone(b.expected.Targets)
			changed.proofs = slices.Clone(b.proofs)
			test.edit(&changed)
			rejectMixedBarrier(t, changed)
		})
	}
}

func TestVerifyTrustedBuildBarrierNamespacesReplayIdentityByType(t *testing.T) {
	b := mixedBarrier(t)
	setJTI := func(index int) {
		b.proofs[index].Attestation = changeBarrierClaims(t, b.private[index], b.proofs[index].Attestation,
			func(c map[string]any) { c["jti"] = jti })
	}
	setJTI(workloadProof)
	setJTI(routeProof)
	verified, err := b.transition.VerifyBarrier(b.now, b.expected, b.intent, b.ordinary, b.proofs)
	if err != nil || len(verified) != len(b.proofs) ||
		verified[workloadProof].Issuer != verified[routeProof].Issuer ||
		verified[workloadProof].JTI != jti || verified[routeProof].JTI != jti ||
		verified[workloadProof].Type == verified[routeProof].Type {
		t.Fatalf("VerifyBarrier did not keep different replay namespaces: %+v (%v)", verified, err)
	}
	setJTI(jobProof)
	rejectMixedBarrier(t, b)
}

func shortenMixedProof(t *testing.T, b *cutoverBarrier, index int) {
	t.Helper()
	b.proofs[index].Attestation = changeBarrierClaims(t, b.private[index], b.proofs[index].Attestation,
		func(c map[string]any) { c["exp"] = b.now.Add(time.Second).Unix() })
	b.now = b.now.Add(time.Second)
}

func rejectMixedBarrier(t *testing.T, b cutoverBarrier) {
	t.Helper()
	verified, err := b.transition.VerifyBarrier(b.now, b.expected, b.intent, b.ordinary, b.proofs)
	if verified != nil || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
		t.Fatalf("VerifyBarrier returned %d proofs and %v for invalid evidence", len(verified), err)
	}
}

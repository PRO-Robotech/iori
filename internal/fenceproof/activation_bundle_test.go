// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func TestActivationBundleDigestBindsAcceptanceAndExactMixedProofs(t *testing.T) {
	b := mixedBarrier(t)
	const receipt = "ior-00000000000000003"
	digest, err := fenceproof.ActivationBundleDigest(b.intent, receipt, b.expected.ObservedAt, b.proofs)
	if err != nil || digest == "" {
		t.Fatalf("accepted bundle digest = %q, %v", digest, err)
	}
	reordered := slices.Clone(b.proofs)
	slices.Reverse(reordered)
	shift := b.expected.ObservedAt.In(time.FixedZone("offset", 3600))
	if same, err := fenceproof.ActivationBundleDigest(b.intent, receipt, shift, reordered); err != nil || same != digest {
		t.Fatalf("canonical bundle changed with order or time zone: %q, %v", same, err)
	}
	for _, tc := range []struct {
		name    string
		alter   func(*fenceproof.TransitionIntent, *string, *time.Time, *[]fenceproof.Proof)
		invalid bool
	}{
		{"other activation receipt", func(_ *fenceproof.TransitionIntent, operation *string, _ *time.Time, _ *[]fenceproof.Proof) {
			*operation = "ior-00000000000000004"
		}, false},
		{"other assignment receipt", func(intent *fenceproof.TransitionIntent, _ *string, _ *time.Time, _ *[]fenceproof.Proof) {
			intent.AssignmentOperationID = "ior-00000000000000005"
		}, false},
		{"other observation", func(_ *fenceproof.TransitionIntent, _ *string, at *time.Time, _ *[]fenceproof.Proof) {
			*at = at.Add(time.Millisecond)
		}, false},
		{"other compact proof", func(_ *fenceproof.TransitionIntent, _ *string, _ *time.Time, proofs *[]fenceproof.Proof) {
			(*proofs)[0].Attestation = b.legacy[0].Attestation
		}, false},
		{"other checkpoint", func(_ *fenceproof.TransitionIntent, _ *string, _ *time.Time, proofs *[]fenceproof.Proof) {
			(*proofs)[0].EvidenceRef = "other-checkpoint"
		}, false},
		{"other mechanism", func(_ *fenceproof.TransitionIntent, _ *string, _ *time.Time, proofs *[]fenceproof.Proof) {
			(*proofs)[routeProof].Mechanism = "fenced_at_owner"
		}, false},
		{"missing target", func(_ *fenceproof.TransitionIntent, _ *string, _ *time.Time, proofs *[]fenceproof.Proof) {
			*proofs = (*proofs)[1:]
		}, true},
		{"duplicate target", func(_ *fenceproof.TransitionIntent, _ *string, _ *time.Time, proofs *[]fenceproof.Proof) {
			(*proofs)[0] = (*proofs)[1]
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent, operation, at, proofs := b.intent, receipt, b.expected.ObservedAt, slices.Clone(b.proofs)
			tc.alter(&intent, &operation, &at, &proofs)
			changed, err := fenceproof.ActivationBundleDigest(intent, operation, at, proofs)
			if (err != nil) != tc.invalid || changed == digest || (!tc.invalid && changed == "") {
				t.Fatalf("altered bundle digest = %q, %v", changed, err)
			}
		})
	}
}

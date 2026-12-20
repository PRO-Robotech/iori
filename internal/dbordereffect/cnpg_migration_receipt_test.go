// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestCNPGMigrationApprovalReceiptPreservesSignedCoordinates(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	f.approval.Target.Job.Gate.Pair.Generation = 1<<55 + 1
	f.approval.Target.Job.Gate.Pair.Revision = 1<<54 + 3
	f.current.Target = f.approval.Target
	signature := f.sign(t, f.approval)
	selection, raw, err := EncodeCNPGMigrationApprovalReceipt(f.approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCNPGMigrationApprovalReceipt(selection, stored)
	if err != nil || decoded.Approval != f.approval || !bytes.Equal(decoded.Signature, signature) {
		t.Fatalf("durable permit lost signed coordinates: %v", err)
	}
	plan, err := f.verifier.Verify(t.Context(), decoded.Approval, decoded.Signature)
	if err != nil || plan.Digest() != selection.ApprovalDigest {
		t.Fatalf("durable permit no longer matches the independently verified plan: %v", err)
	}
	for _, foreign := range []workloaddelivery.JobMigrationSelection{
		{DecisionID: uid(47), ApprovalDigest: selection.ApprovalDigest},
		{DecisionID: selection.DecisionID, ApprovalDigest: f.approval.Target.Job.ImageDigest},
	} {
		if _, err := DecodeCNPGMigrationApprovalReceipt(foreign, stored); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("foreign selection was accepted: %v", err)
		}
	}
	signature[0] ^= 1
	_, tampered, err := EncodeCNPGMigrationApprovalReceipt(f.approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = DecodeCNPGMigrationApprovalReceipt(selection, tampered)
	if err != nil {
		t.Fatal(err)
	}
	before := f.reads
	if _, err := f.verifier.Verify(t.Context(), decoded.Approval, decoded.Signature); !errors.Is(err, dborderowner.ErrDenied) || f.reads != before {
		t.Fatalf("tampered signature reached the authority read: %v", err)
	}
}

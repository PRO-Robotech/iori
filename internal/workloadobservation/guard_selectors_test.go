// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestGuardSelectorBindsInstalledOwnerPositionAndRead(t *testing.T) {
	owner := ReceiptOwner{Role: ReceiptPlanRole, Identity: "spiffe://site.test/plan-a"}
	target := ObservationTarget{WorkloadTargetID: "workloads-a"}
	target.Scope.Address = store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001"}
	read := GuardReadScope{
		Reference: workloaddelivery.Reference{Path: "config/data/runtime", Version: "2"},
		Keys:      []string{"api"},
	}
	want, err := GuardSelectorDigest(2, owner, target, read)
	if err != nil || !workloaddelivery.ValidMaterialDigest(want) {
		t.Fatalf("metadata selector could not be derived: %v", err)
	}
	changedTarget, changedRead := target, read
	changedTarget.Scope.Address.AccountID = "account-b"
	changedRead.Reference.Version = "3"
	foreignOwner := ReceiptOwner{Role: owner.Role, Identity: "spiffe://site.test/plan-b"}
	for _, variant := range []struct {
		step   uint16
		owner  ReceiptOwner
		target ObservationTarget
		read   GuardReadScope
	}{
		{3, owner, target, read},
		{2, foreignOwner, target, read},
		{2, owner, changedTarget, read},
		{2, owner, target, changedRead},
	} {
		got, err := GuardSelectorDigest(variant.step, variant.owner, variant.target, variant.read)
		if err != nil || got == want {
			t.Fatalf("metadata selector lost an installed coordinate: %v", err)
		}
	}
	effect := ReceiptOwner{Role: ReceiptEffectRole, Identity: owner.Identity}
	if _, err := GuardSelectorDigest(2, effect, target, read); err == nil {
		t.Fatal("physical Effect could use the generic metadata selector")
	}
}

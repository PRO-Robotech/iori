// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestScopedObservationGuardRejectsAmbiguousSlot(t *testing.T) {
	effects := []apigrpc.ScopedObservationSlot{
		{ID: "shared", Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/effect-a"}},
		{ID: "shared", Profile: apigrpc.ControllerProfile{PeerURI: "spiffe://site.test/effect-b"}},
	}
	guards := []ScopedObservationGuard{{SlotID: "shared", Proofs: new(workloadgrant.Verifier)}}
	slots, err := installScopedObservationGuards(nil, effects, guards)
	if slots != nil || err == nil || err.Error() != "Guard requires one installed scoped observation slot and signed proof verifier" {
		t.Fatalf("Guard assembly selected an ambiguous Effect slot: %v", err)
	}
	slots, err = installScopedObservationGuards(nil, effects, nil)
	if err != nil || len(slots) != len(effects) {
		t.Fatalf("an unconfigured Guard changed Effect peer slots: %v", err)
	}
}

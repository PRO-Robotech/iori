// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestControllerTargetPreservesTrustPolicyTransitionPresence(t *testing.T) {
	const operation = "ior-00000000000000001"
	generation := store.AssignmentRecord{Generation: 2}
	intent := &store.TrustedBuildTransition{PreviousAssignmentGeneration: 1, SuccessorGeneration: 2,
		AssignmentOperationID: operation}
	for _, tc := range []struct {
		name, targetMode, policyMode string
		open                         bool
		intent                       *store.TrustedBuildTransition
	}{
		{"closed legacy policy", "pending_barrier", "closed", false, nil},
		{"staged bound transition", "pending_barrier", "closed", true, intent},
		{"published transition", "active", "base", false, intent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := store.AssignmentState{TrustedBuild: store.TrustedBuildState{
				Mode: tc.policyMode, TransitionOpen: tc.open, Transition: tc.intent,
			}}
			reply, err := controllerTargetMessage(state, &generation, tc.targetMode, "usable")
			if err != nil {
				t.Fatal(err)
			}
			wire, err := proto.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			received := new(ioriv1.ControllerTarget)
			if err := proto.Unmarshal(wire, received); err != nil {
				t.Fatal(err)
			}
			policy := received.GetTrustedBuildState()
			if policy.GetMode() != tc.policyMode || policy.TransitionOpen == nil ||
				policy.GetTransitionOpen() != tc.open || policy.GetAssignmentGeneration() != generation.Generation {
				t.Fatalf("unexpected policy on the wire: %+v", policy)
			}
			transition := policy.GetTransition()
			if (tc.intent == nil && transition != nil) || (tc.intent != nil && transition.GetAssignmentOperationId() != operation) {
				t.Fatalf("unexpected bound intent: %+v", transition)
			}
		})
	}
}

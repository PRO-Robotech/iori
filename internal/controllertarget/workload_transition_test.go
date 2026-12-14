// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadProofAuthorityBindsPendingTransitionAndKeepsPublishedBaseClosed(t *testing.T) {
	const controller = "controller"
	key := workloadfence.Key{InstallationID: "installation", OwnerID: "owner", TargetID: "slot",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid protected inventory")
	}
	pair := workloadfence.Pair{Generation: 3, Revision: 2, TargetsDigest: digest}
	snapshot := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Generation: pair.Generation, Mode: "pending_barrier", Revision: proto.Int64(pair.Revision),
			Address: &ioriv1.EnvironmentAddress{AccountId: key.Address.AccountID, ProjectId: key.Address.ProjectID,
				ApplicationId: key.Address.ApplicationID, EnvironmentId: key.Address.EnvironmentID}},
		PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: pair.Revision, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{}},
		ProtectedTargetsDigest: digest, ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}},
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "closed", AssignmentGeneration: pair.Generation,
			PolicyId: "builder", PolicyRevision: "p1", Generation: 1, PolicyDigest: "sha256:" + strings.Repeat("a", 64),
			RequiredPlatforms: []string{"linux/amd64"}},
	}
	state := snapshot.TrustedBuildState
	state.Transition = &ioriv1.TrustedBuildTransition{
		PreviousPolicy: &ioriv1.TrustedBuildPolicyEpoch{PolicyId: state.PolicyId, PolicyRevision: state.PolicyRevision,
			Generation: state.Generation, PolicyDigest: state.PolicyDigest},
		NextPolicy:                      &ioriv1.TrustedBuildPolicyEpoch{Generation: state.Generation + 1},
		PredecessorAssignmentGeneration: pair.Generation - 1,
		SuccessorAssignmentGeneration:   pair.Generation,
		Revision:                        pair.Revision,
		ProtectedTargetsDigest:          digest,
		ControllerSubjectId:             controller,
		AssignmentOperationId:           "ior-00000000000000001",
	}
	source := &targetFixture{Controller: controller, Account: key.Address.AccountID, reply: snapshot}
	authority := &Authority{cfg: AuthorityConfig{Key: key, ControllerID: controller, Targets: source}}
	profile := func() (bool, error) {
		intent, err := authority.AuthorizeInstalledProof(t.Context(), key, pair, controller)
		return intent != nil, err
	}
	intent, err := authority.AuthorizeInstalledProof(t.Context(), key, pair, controller)
	if err != nil || intent == nil || intent.InstallationID != key.InstallationID ||
		intent.PreviousPolicy.Digest != state.PolicyDigest || intent.NextPolicy.ID != "" ||
		intent.NextPolicy.Generation != state.Generation+1 || intent.TargetsDigest != digest ||
		intent.AssignmentOperationID != state.Transition.AssignmentOperationId {
		t.Fatalf("exact pending return-to-base intent = %+v, %v", intent, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.TrustedBuildState)
	}{
		{"missing pending transition", func(p *ioriv1.TrustedBuildState) { p.Transition = nil }},
		{"wrong policy digest", func(p *ioriv1.TrustedBuildState) { p.Transition.PreviousPolicy.PolicyDigest = "" }},
		{"missing policy", func(p *ioriv1.TrustedBuildState) { p.Transition.NextPolicy = nil }},
		{"other successor", func(p *ioriv1.TrustedBuildState) { p.Transition.SuccessorAssignmentGeneration++ }},
		{"other controller", func(p *ioriv1.TrustedBuildState) { p.Transition.ControllerSubjectId = "other-controller" }},
		{"other inventory", func(p *ioriv1.TrustedBuildState) { p.Transition.ProtectedTargetsDigest = state.PolicyDigest }},
		{"empty operation", func(p *ioriv1.TrustedBuildState) { p.Transition.AssignmentOperationId = "" }},
		{"unexpected state mode", func(p *ioriv1.TrustedBuildState) { p.Mode = "base" }},
		{"pending transition marked closed", func(p *ioriv1.TrustedBuildState) { p.TransitionOpen = proto.Bool(false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(snapshot)
			tc.edit(source.reply.TrustedBuildState)
			if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
				t.Fatalf("inexact intent selected an attestation profile: %t, %v", present, err)
			}
		})
	}
	legacy := proto.CloneOf(snapshot)
	legacy.TrustedBuildState.PolicyDigest, legacy.TrustedBuildState.Transition = "", nil
	source.reply = legacy
	if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("missing discriminator selected v1 for a closed assignment: %t, %v", present, err)
	}
	legacy.TrustedBuildState.TransitionOpen = proto.Bool(false)
	if present, err := profile(); present || err != nil {
		t.Fatalf("explicitly ordinary legacy assignment failed to select v1: %t, %v", present, err)
	}
	legacy.TrustedBuildState.AssignmentGeneration++
	if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("another generation selected v1 for a closed assignment: %t, %v", present, err)
	}
	legacy.TrustedBuildState.AssignmentGeneration--
	legacy.TrustedBuildState.TransitionOpen = proto.Bool(true)
	if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("open transition with missing intent selected v1: %t, %v", present, err)
	}
	published := proto.CloneOf(snapshot)
	published.Target.Mode = "active"
	policy := published.TrustedBuildState
	policy.Mode, policy.PolicyId, policy.PolicyRevision, policy.PolicyDigest = "base", "", "", ""
	policy.TransitionOpen = proto.Bool(false)
	policy.Generation++
	source.reply = published
	if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("published transition allowed ordinary reattestation: %t, %v", present, err)
	}
	if _, err := authority.AuthorizeBaseAdmission(t.Context(), key, pair, controller); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("published return-to-base admitted a workload without mixed opening: %v", err)
	}
	policy.Transition = nil
	published.Target.Generation++
	pair.Generation++
	policy.AssignmentGeneration++
	if present, err := profile(); present || err != nil {
		t.Fatalf("ordinary successor failed to select v1: %t, %v", present, err)
	}
	if admission, err := authority.AuthorizeBaseAdmission(t.Context(), key, pair, controller); err != nil ||
		admission.PolicyGeneration != policy.Generation {
		t.Fatalf("ordinary successor base admission = %+v, %v", admission, err)
	}
	policy.TransitionOpen = proto.Bool(true)
	if _, err := authority.AuthorizeBaseAdmission(t.Context(), key, pair, controller); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("contradictory base mode permitted workload admission: %v", err)
	}
	if present, err := profile(); present || !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("contradictory base mode selected ordinary attestation: %t, %v", present, err)
	}
}

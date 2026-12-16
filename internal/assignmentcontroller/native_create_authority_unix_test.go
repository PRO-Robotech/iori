//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPreparedNativeCreateRequiresFreshExactPendingTarget(t *testing.T) {
	fixture := newInstallationWorkloadFixture(t)
	fixture.open()
	owner := fixture.enrollment.Owners[0]
	current, err := fixture.controller.readTarget(t.Context(), fixture.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := current.policyDigest()
	if err != nil {
		t.Fatal(err)
	}
	receipt := kubeobserve.PreparedWorkloadCreate{Scope: kubeobserve.PreparedWorkloadCreateScope{
		InstallationID: owner.InstallationID, ControllerID: owner.ControllerID, Address: owner.Address,
		TargetID: owner.Target.TargetID, ComponentID: owner.OrdinaryWorkloadComponentID,
		Generation: current.pair.Generation, Revision: current.pair.Revision, TargetsDigest: current.pair.Digest,
		SpecDigest: current.target.GetCurrent().GetSpecDigest(), PolicyDigest: policyDigest,
	}}
	check := func(r kubeobserve.PreparedWorkloadCreate) error {
		return fixture.controller.CheckPreparedWorkloadCreate(t.Context(), r)
	}
	if err := check(receipt); err != nil {
		t.Fatalf("exact pending assignment refused: %v", err)
	}

	for _, tc := range []struct {
		name string
		edit func(*kubeobserve.PreparedWorkloadCreateScope)
	}{
		{"project", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.Address.ProjectID = "different-project" }},
		{"owner", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.TargetID = "different-owner" }},
		{"generation", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.Generation++ }},
		{"revision", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.Revision++ }},
		{"spec digest", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.SpecDigest = testWorkloadDigest("e") }},
		{"policy digest", func(s *kubeobserve.PreparedWorkloadCreateScope) { s.PolicyDigest = testWorkloadDigest("f") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := receipt
			tc.edit(&altered.Scope)
			if err := check(altered); err == nil {
				t.Fatal("prepared mutation was authorized for a different assignment")
			}
		})
	}
	fixture.live.Target.Mode = activeMode
	if err := check(receipt); err == nil {
		t.Fatal("active assignment accepted a first native creation")
	}
	fixture.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
		return nil, status.Error(codes.PermissionDenied, "revoked")
	}
	if err := check(receipt); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected the current denial, got %v", err)
	}
	if fixture.posts.Load() != 0 || fixture.provisions != 0 {
		t.Fatal("admission check dispatched a native write")
	}
}

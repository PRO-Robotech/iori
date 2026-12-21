//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGQualificationUsesTheControllerJournalVolume(t *testing.T) {
	f := newCNPGQualifierFixture(t)
	ctx, order := t.Context(), f.draft.Order
	qualified, err := f.qualifier.Qualify(ctx, order)
	if err != nil {
		t.Fatal(err)
	}
	volume := filepath.Join(f.renderer.directory, "pvc")
	if err := os.Mkdir(volume, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(volume, 0770); err != nil {
		t.Fatal(err)
	}
	journal, err := assignmentcontroller.OpenJournalVolume(volume)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	directory := filepath.Join(volume, "journal")
	plan := CNPGOrderPlanConfig{Profile: f.renderer.profile, ApprovedDirectory: directory, ApprovalKey: f.renderer.approvalKey}
	newInstaller := func(plan CNPGOrderPlanConfig) (*CNPGOrderPlanRenderer, *CNPGOrderPlanInstaller) {
		t.Helper()
		renderer, err := NewCNPGOrderPlanRenderer(plan)
		if err != nil {
			t.Fatal(err)
		}
		verifier := f.installer.verifier
		installer, err := NewCNPGOrderPlanInstaller(CNPGOrderPlanInstallerConfig{
			Renderer: renderer, Actor: verifier.actor, CaptureKey: verifier.captureKey, ReadState: verifier.readState,
		})
		if err != nil {
			t.Fatal(err)
		}
		return renderer, installer
	}
	_, standalone := newInstaller(plan)
	if err := standalone.Install(ctx, qualified); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("ordinary installer accepted a group-writable PVC ancestor: %v", err)
	}
	plan.OpenJournal = journal.OpenPrivateDirectory
	renderer, installer := newInstaller(plan)
	issued := 0
	issue := func(context.Context, dborderowner.EffectOrder) (CNPGQualifiedOrderApproval, error) {
		issued++
		return qualified, nil
	}
	if err := installer.Ensure(ctx, order, issue); err != nil || issued != 1 {
		t.Fatalf("install on the open journal: %v, issued %d", err, issued)
	}
	approval := filepath.Join(directory, f.draft.ApprovalFile)
	if err := os.Remove(approval); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := installer.Ensure(ctx, order, issue); err != nil || issued != 1 {
			t.Fatalf("resume without reissuing: %v, issued %d", err, issued)
		}
	}
	if _, err := renderer.Load(ctx, order); err != nil {
		t.Fatalf("read installed plan by order: %v", err)
	}
	if _, err := renderer.LoadTarget(ctx, f.draft.Objects[0].Target); err != nil {
		t.Fatalf("read installed plan by native target: %v", err)
	}

	moved := filepath.Join(volume, "original")
	if err := os.Rename(directory, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := installer.Ensure(ctx, order, issue); !errors.Is(err, dborderowner.ErrUnavailable) || issued != 1 {
		t.Fatalf("replaced journal was treated as missing approval: %v, issued %d", err, issued)
	}
	if err := os.Remove(directory); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, directory); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := renderer.Load(ctx, order); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("read without the open controller journal: %v", err)
	}
	if err := installer.Ensure(ctx, order, issue); !errors.Is(err, dborderowner.ErrUnavailable) || issued != 1 {
		t.Fatalf("closed journal was treated as missing approval: %v, issued %d", err, issued)
	}
}

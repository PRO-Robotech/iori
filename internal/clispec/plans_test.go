// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package clispec

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRollbackPreservesCurrentJobs(t *testing.T) {
	oldWeb := &ioriv1.ComponentSpec{ComponentId: "web", Kind: "web", Replicas: proto.Int32(2)}
	oldWorker := &ioriv1.ComponentSpec{ComponentId: "worker", Kind: "worker"}
	oldJob := &ioriv1.ComponentSpec{ComponentId: "schema", Kind: "job", RunKey: proto.String("old-run")}
	currentJob := &ioriv1.ComponentSpec{ComponentId: "schema", Kind: "job", RunKey: proto.String("keep-this-run")}
	history := declaration(oldWorker, oldJob, oldWeb)
	current := declaration(currentJob, &ioriv1.ComponentSpec{ComponentId: "web", Kind: "web", Replicas: proto.Int32(8)})
	got, err := Rollback(history, current, RollbackRuleVersion)
	if err != nil || !proto.Equal(got, declaration(currentJob, oldWeb, oldWorker)) {
		t.Fatalf("unexpected rollback declaration: %v %v", got, err)
	}
	got.Components[0].RunKey = proto.String("changed-in-copy")
	if currentJob.GetRunKey() != "keep-this-run" {
		t.Fatal("rollback changed the base revision")
	}
	if _, err := Rollback(declaration(&ioriv1.ComponentSpec{ComponentId: "schema", Kind: "worker"}), current, RollbackRuleVersion); err == nil ||
		!strings.Contains(err.Error(), `"schema"`) {
		t.Fatalf("expected exact Job collision: %v", err)
	}
}

func TestPromotionComparesLongLivedDigests(t *testing.T) {
	image := "@sha256:" + strings.Repeat("a", 64)
	source := declaration(&ioriv1.ComponentSpec{ComponentId: "frontend", Kind: "web", Image: "registry.example/staging/frontend" + image})
	target := declaration(
		&ioriv1.ComponentSpec{ComponentId: "frontend", Kind: "web", Image: "registry.example/prod/frontend" + image},
		&ioriv1.ComponentSpec{ComponentId: "prod-job", Kind: "job", RunKey: proto.String("one")},
	)
	if err := CheckPromotion(source, target); err != nil {
		t.Fatal(err)
	}
	target.Components[0].Image = "registry.example/prod/frontend@sha256:" + strings.Repeat("b", 64)
	if err := CheckPromotion(source, target); err == nil || !strings.Contains(err.Error(), `"frontend"`) {
		t.Fatalf("expected image digest mismatch: %v", err)
	}
}

func declaration(components ...*ioriv1.ComponentSpec) *ioriv1.ApplicationSpec {
	return &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: components}
}

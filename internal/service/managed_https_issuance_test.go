// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/managedroute"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestManagedHTTPSIssuanceRequiresCurrentAutomaticDeclaration(t *testing.T) {
	addr := &ioriv1.EnvironmentAddress{AccountId: "acc0123456789abcdefg", ProjectId: "prj0123456789abcdefg", ApplicationId: "iap-0123456789abcdefg", EnvironmentId: "ien-0123456789abcdefg"}
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	obs := &ManagedIssuerRead{InstallationID: "kind", AssignmentID: "assignment-id", AssignmentDigest: digest("a"),
		Status: &ioriv1.ManagedHTTPSIssuerStatus{ComponentId: "app", ClusterId: "cluster", NamespaceUid: "4f747abb-11b7-4965-a331-15cd75f87fc9",
			DeploymentUid: "16b0105c-c19b-4079-816f-e05ce992c833", ServiceAccountUid: "4f747abb-11b7-4965-a331-15cd75f87fc7",
			IssuerUid: "4f747abb-11b7-4965-a331-15cd75f87fc1", Generation: 2, Revision: 3, ProtectedTargetsDigest: digest("b"), SpecDigest: digest("c")}}
	target := &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 2, Revision: proto.Int64(3), Address: addr},
		ProtectedTargetsDigest: digest("b"), PlanState: "usable",
		Current:              &ioriv1.SpecSnapshot{Revision: 3, SpecDigest: digest("c"), Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{Kind: "web", ComponentId: "app"}}}},
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: "cluster", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
		TrustedBuildState:    &ioriv1.TrustedBuildState{Mode: "base", Generation: 1, AssignmentGeneration: 2, RequiredPlatforms: []string{"linux/amd64"}}}
	current := proto.CloneOf(target)
	obs.attach(current)
	grant := current.GetManagedHttpsIssuance()
	name := managedroute.Name("kind", "cluster", addr.AccountId, addr.ProjectId, addr.ApplicationId, addr.EnvironmentId, "app")
	if grant.GetRouteName() != name || grant.GetAssignmentId() != obs.AssignmentID ||
		grant.GetAssignmentDigest() != obs.AssignmentDigest || grant.GetIssuerUid() != obs.Status.IssuerUid {
		t.Fatal("issuance is not bound to the live assignment")
	}
	for _, row := range []struct {
		name   string
		change func(*ioriv1.ControllerTarget)
		status bool
	}{
		{"missing identity", func(c *ioriv1.ControllerTarget) { c.LiveWorkloadIdentity = nil }, false},
		{"stale identity", func(c *ioriv1.ControllerTarget) {
			c.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}, false},
		{"different cluster", func(c *ioriv1.ControllerTarget) { c.LiveWorkloadIdentity.ClusterId = "other" }, false},
		{"inactive assignment", func(c *ioriv1.ControllerTarget) { c.Target.Mode = "draining" }, false},
		{"stale generation", func(c *ioriv1.ControllerTarget) { c.Target.Generation++ }, false},
		{"new revision", func(c *ioriv1.ControllerTarget) { c.Current.Revision++ }, false},
		{"stale proof", func(c *ioriv1.ControllerTarget) { c.ProtectedTargetsDigest = digest("e") }, false},
		{"suspended", func(c *ioriv1.ControllerTarget) { c.Current.Spec.Components[0].Suspended = true }, true},
		{"worker", func(c *ioriv1.ControllerTarget) { c.Current.Spec.Components[0].Kind = "worker" }, true},
		{"external route", func(c *ioriv1.ControllerTarget) {
			c.Current.Spec.Components[0].Route = &ioriv1.ExternalRef{Id: "external"}
		}, true},
		{"policy transition", func(c *ioriv1.ControllerTarget) { c.TrustedBuildState.TransitionOpen = proto.Bool(true) }, true},
		{"retiring route", func(c *ioriv1.ControllerTarget) { c.RouteRetirements = []*ioriv1.RouteRetirement{{}} }, true},
		{"retiring workload", func(c *ioriv1.ControllerTarget) { c.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{}} }, true},
		{"more retirements", func(c *ioriv1.ControllerTarget) { c.MoreWorkloadRetirements = true }, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			current := proto.CloneOf(target)
			row.change(current)
			obs.attach(current)
			if (current.ManagedHttpsIssuer != nil) != row.status {
				t.Fatal("wrong observation scope")
			}
			if current.GetManagedHttpsIssuance() != nil {
				t.Fatal("authorization outlived the assignment")
			}
		})
	}
}

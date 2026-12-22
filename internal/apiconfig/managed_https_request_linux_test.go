//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestManagedHTTPSCertificateAuthorization(t *testing.T) {
	const issuerUID = "ceb592ee-3e6a-4078-b654-de2c71ca1431"
	for _, test := range []struct {
		name    string
		edit    func(*ioriv1.ControllerTarget)
		onClose bool
	}{
		{"current", nil, false},
		{"issuer observation alone", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuance = nil }, false},
		{"missing issuer", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuer = nil }, false},
		{"different issuer UID", func(target *ioriv1.ControllerTarget) {
			target.ManagedHttpsIssuance.IssuerUid = managedHTTPSFixtureAudit
		}, false},
		{"another route", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuance.RouteName += "-other" }, false},
		{"stale assignment", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuance.AssignmentId = "different" }, false},
		{"another digest", func(target *ioriv1.ControllerTarget) {
			target.ManagedHttpsIssuance.AssignmentDigest = "sha256:" + strings.Repeat("4", 64)
		}, false},
		{"different SA", func(target *ioriv1.ControllerTarget) {
			target.ManagedHttpsIssuer.ServiceAccountUid = managedHTTPSFixtureAudit
		}, false},
		{"expired identity", func(target *ioriv1.ControllerTarget) {
			target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}, false},
		{"withdrawn during inspection", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuance = nil }, true},
		{"changed issuer during inspection", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuer.IssuerUid = managedHTTPSFixtureAudit }, true},
		{"assignment changed during inspection", func(target *ioriv1.ControllerTarget) { target.ManagedHttpsIssuance.AssignmentId = "different" }, true},
		{"policy changed during inspection", func(target *ioriv1.ControllerTarget) { target.TrustedBuildState.Generation++ }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
				t.Fatal(err)
			}
			a := f.workload.managedHTTPS().authority
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			selection, err := a.resolve(ctx, f.scope, "app", f.version)
			if err != nil {
				t.Fatal(err)
			}
			p := selection.plan
			target := p.IssuerTarget()
			intent, err := issuercontrol.NewAssignmentIntent(issuercontrol.AssignmentIntent{
				Ref: issuercontrol.AssignmentRef{ID: "issuer-assignment-1"}, InstallationID: a.profile.InstallationID,
				ClusterID: a.profile.ClusterID, Target: target, Revision: f.version, SpecDigest: selection.selection.specDigest, Action: issuercontrol.AssignmentEnsure,
			})
			if err != nil {
				t.Fatal(err)
			}
			f.target.ManagedHttpsIssuer = &ioriv1.ManagedHTTPSIssuerStatus{
				IssuerUid: issuerUID, ComponentId: target.ComponentID, ClusterId: a.profile.ClusterID, NamespaceUid: target.Deployment.NamespaceUID,
				DeploymentUid: target.Deployment.UID, ServiceAccountUid: string(target.ServiceAccountUID), Generation: f.version.Generation,
				Revision: f.version.Revision, ProtectedTargetsDigest: f.version.TargetsDigest, SpecDigest: selection.selection.specDigest,
			}
			f.target.ManagedHttpsIssuance = &ioriv1.ManagedHTTPSIssuance{
				AssignmentId: intent.Ref.ID, AssignmentDigest: intent.Ref.Digest, IssuerUid: issuerUID, RouteName: strings.Split(p.Hostname(), ".")[0],
			}
			if test.edit != nil && !test.onClose {
				test.edit(f.target)
			}
			before := f.reads
			observed := 0
			err = a.checkCertificate(ctx, target.Address, f.version, issuerUID, func(route *kubeobserve.ManagedHTTPSRoute) error {
				observed++
				if f.reads != before+1 || route.IssuerPlan() != p.IssuerPlan() {
					t.Fatal("inspection not bound to the opening target")
				}
				if test.onClose {
					test.edit(f.target)
				}
				return nil
			})
			if test.edit == nil || test.onClose {
				if observed != 1 || f.reads != before+2 {
					t.Fatalf("inspections=%d extra reads=%d err=%v", observed, f.reads-before, err)
				}
			} else if observed != 0 {
				t.Fatal("inspected an unauthorized route")
			}
			if (err == nil) != (test.edit == nil) {
				t.Fatalf("authorization result: %v", err)
			}
		})
	}
}

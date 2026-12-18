//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestManagedHTTPSControllerFencesIssuerAndRouteSeparately(t *testing.T) {
	revoked := errors.New("controller ready revision changed")
	for _, tc := range []struct {
		name                string
		readyChecksAllowed  int
		advanceDuringIssuer bool
		wantIssuerCalls     int
		want                error
	}{
		{name: "revoked before issuer dispatch", readyChecksAllowed: 1, want: revoked},
		{name: "superseded while preparing issuer", readyChecksAllowed: 3, advanceDuringIssuer: true, wantIssuerCalls: 1, want: workloadfence.ErrStale},
		{name: "revoked before Kubernetes route effects", readyChecksAllowed: 3, wantIssuerCalls: 1, want: revoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
				t.Fatal(err)
			}
			issuerCalls, readyChecks := 0, 0
			var issuerAuthority func(context.Context) error
			reconcile := f.workload.reconcileReadyManagedHTTPS(func(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute,
				check func(context.Context) error,
			) (string, error) {
				issuerCalls++
				issuerAuthority = check
				if issuerPlan := route.IssuerPlan(); issuerPlan.Deployment != f.fence.Object ||
					issuerPlan.Namespace != f.scope.Address.AccountID || issuerPlan.Hostname == "" {
					t.Fatalf("issuer received a different lifetime or plan: %+v", issuerPlan)
				}
				if tc.advanceDuringIssuer {
					f.target.Target.Revision = proto.Int64(f.version.Revision + 1)
					f.target.Current.Revision = f.version.Revision + 1
				}
				if err := check(ctx); err != nil {
					return "", err
				}
				return managedHTTPSFixtureAudit, nil
			})
			observation, err := reconcile(t.Context(), assignmentcontroller.ManagedHTTPSWorkload{
				Scope: f.scope, ComponentID: "app", Revision: f.version,
				Traffic: kubeobserve.ManagedHTTPSTrafficBasis{
					Revision: f.version, ClusterID: f.fence.Object.ClusterID, NamespaceUID: f.fence.Object.NamespaceUID,
					DeploymentUID: f.fence.Object.UID, Pods: []kubeobserve.ManagedHTTPSReadyPod{{
						UID: managedHTTPSFixtureAudit, ResourceVersion: "21", ContainerID: "containerd://fixture",
					}},
				},
			}, func(context.Context) error {
				readyChecks++
				if readyChecks > tc.readyChecksAllowed {
					return revoked
				}
				return nil
			})
			if observation.Endpoint != "" || !errors.Is(err, tc.want) || issuerCalls != tc.wantIssuerCalls {
				t.Fatalf("route reconciled after authority changed: observation=%+v error=%v issuer calls=%d", observation, err, issuerCalls)
			}
			if issuerAuthority != nil && !errors.Is(issuerAuthority(t.Context()), context.Canceled) {
				t.Fatal("issuer authority outlived the reconciliation")
			}
		})
	}
}

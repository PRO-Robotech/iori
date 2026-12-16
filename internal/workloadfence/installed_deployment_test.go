// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestReadInstalledDeploymentRequiresTheCurrentOrdinaryCommand(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	image := "registry.example/app@" + digest
	key := Key{InstallationID: "fixture", OwnerID: "slot", TargetID: "slot",
		Address: store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}}
	obj := Object{ClusterID: "cluster", Namespace: key.Address.AccountID, NamespaceUID: "ns-uid",
		Name: key.Address.EnvironmentID, UID: "dep-uid"}
	pair := Pair{Generation: 2, Revision: 3, TargetsDigest: digest}
	const controller, component = "controller", "worker"
	change, changeDigest, err := NormalizeChange(WorkloadChange{Replicas: 1, Template: json.RawMessage(`{
		"metadata":{"annotations":{"iori.pro-robotech.io/assignment-generation":"2","iori.pro-robotech.io/spec-revision":"3",
		"iori.pro-robotech.io/launch-plan-digest":"` + digest + `","iori.pro-robotech.io/profile-digest":"` + digest + `"}},
		"spec":{"containers":[{"name":"app","image":"` + image + `"}]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	request := WorkRequest{ID: "write", ControllerIdentity: controller, ComponentID: component, Pair: pair, ChangeDigest: changeDigest}
	marker := commandMarker(key, request, nil)
	before := ObjectState{Object: obj, Gate: "gate-open", Command: "none", ResourceVersion: "1"}
	after := ObjectState{Object: obj, Gate: before.Gate, Command: marker, ResourceVersion: "2"}
	now := time.Now()
	for _, tc := range []struct {
		name   string
		change func(*InstalledDeploymentQuery, *Fence, *Command)
	}{
		{name: "committed current template"},
		{name: "foreign physical UID", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) { q.Object.UID = "foreign" }},
		{name: "wrong controller", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) {
			q.ControllerIdentity = "foreign"
		}},
		{name: "closed fence", change: func(_ *InstalledDeploymentQuery, f *Fence, _ *Command) { f.State = Installed }},
		{name: "pending command blocks even with a last marker", change: func(_ *InstalledDeploymentQuery, f *Fence, c *Command) {
			f.Pending = c
		}},
		{name: "pending seal blocks even with a last marker", change: func(_ *InstalledDeploymentQuery, f *Fence, _ *Command) {
			f.Seal = &SealIntent{}
		}},
		{name: "past generation under same revision", change: func(_ *InstalledDeploymentQuery, _ *Fence, c *Command) {
			c.Pair.Generation--
		}},
		{name: "past revision under same generation", change: func(_ *InstalledDeploymentQuery, _ *Fence, c *Command) {
			c.Pair.Revision--
		}},
		{name: "routed command", change: func(_ *InstalledDeploymentQuery, _ *Fence, c *Command) {
			c.Rollout = &RouteReservation{Scope: routeledger.Scope{RouteID: "route"}}
		}},
		{name: "wrong approved profile", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) {
			q.ProfileDigest = "sha256:" + strings.Repeat("b", 64)
		}},
		{name: "wrong approved launch", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) {
			q.LaunchPlanDigest = "sha256:" + strings.Repeat("b", 64)
		}},
		{name: "wrong rendered change", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) {
			q.ChangeDigest = "sha256:" + strings.Repeat("b", 64)
		}},
		{name: "wrong native image", change: func(q *InstalledDeploymentQuery, _ *Fence, _ *Command) {
			q.ManifestReference = "registry.example/app@sha256:" + strings.Repeat("b", 64)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fence := Fence{Key: key, Object: obj, Pair: pair, ControllerIdentity: controller, LastCommand: marker,
				State: Open, Sequence: 7, InstalledAt: now.Add(-time.Minute), BarrierExpiresAt: now,
				BarrierDigest: digest, BaseAdmission: &BaseAdmission{Key: key, Pair: pair, ControllerIdentity: controller}}
			command := Command{ID: request.ID, ControllerIdentity: controller, ComponentID: component,
				Pair: pair, ChangeDigest: changeDigest, Patch: Patch{Before: before, Gate: before.Gate, Command: marker, Workload: &change},
				State: Committed, Outcome: &after}
			query := InstalledDeploymentQuery{Object: obj, OwnerID: key.OwnerID, Pair: pair, ControllerIdentity: controller, ComponentID: component,
				Replicas: 1, LaunchPlanDigest: digest, ProfileDigest: digest, ChangeDigest: changeDigest, DeclaredImage: image, ManifestReference: image}
			if tc.change != nil {
				tc.change(&query, &fence, &command)
			}
			journal := &routedTestJournal{head: &fence, commands: map[string]*Command{request.ID: &command}}
			owner := &Owner{key: key, object: obj, journal: journal}
			installation, err := NewInstallationOpenFenceReader(key.InstallationID, key.TargetID, controller,
				obj.ClusterID, "acc1123456789abcdefg", journal,
				func(_ context.Context, _ Key, _ Object) (ObjectState, error) {
					t.Fatal("command read unexpectedly accessed Kubernetes")
					return ObjectState{}, ErrUnavailable
				})
			if err != nil {
				t.Fatal(err)
			}
			check := func(kind string, got InstalledDeployment, err error) {
				t.Helper()
				if tc.change == nil {
					if err != nil || got.Marker != marker || got.Sequence != fence.Sequence || got.ReadAt.Before(got.MeasuredAt) {
						t.Fatalf("%s installed command = %+v, %v", kind, got, err)
					}
				} else if err == nil {
					t.Fatalf("%s unexpected installed command = %+v", kind, got)
				}
			}
			got, err := owner.ReadInstalledDeployment(t.Context(), query)
			check("fixed", got, err)
			got, err = installation.ReadInstalledDeployment(t.Context(), key.Address, query)
			check("installation", got, err)
			if tc.change == nil {
				foreign := key.Address
				foreign.ProjectID = "foreign"
				if got, err := installation.ReadInstalledDeployment(t.Context(), foreign, query); err == nil {
					t.Fatalf("foreign project read command %+v", got)
				}
			}
		})
	}
}

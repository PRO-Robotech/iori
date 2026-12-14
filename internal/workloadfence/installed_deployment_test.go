// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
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
	key := Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "slot",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env"}}
	obj := Object{ClusterID: "cluster", Namespace: "account", NamespaceUID: "ns-uid", Name: "deployment", UID: "dep-uid"}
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
				Replicas: 1, LaunchPlanDigest: digest, ProfileDigest: digest, DeclaredImage: image, ManifestReference: image}
			if tc.change != nil {
				tc.change(&query, &fence, &command)
			}
			journal := &routedTestJournal{head: &fence, commands: map[string]*Command{request.ID: &command}}
			owner := &Owner{key: key, object: obj, journal: journal}
			got, err := owner.ReadInstalledDeployment(t.Context(), query)
			if tc.change == nil {
				if err != nil || got.Marker != marker || got.Sequence != fence.Sequence || got.ReadAt.Before(got.MeasuredAt) {
					t.Fatalf("installed command = %+v, %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("unexpected installed command = %+v", got)
			}
		})
	}
}

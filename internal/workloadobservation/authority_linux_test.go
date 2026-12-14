// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestClosingLaunchObservationRequiresIndependentCorroboration(t *testing.T) {
	approved := &effectreadback.WorkloadPlan{SnapshotID: "approval-a", ProfileID: "profile-a"}
	matching := *approved
	matching.ReadAt = time.Now()
	changed := matching
	changed.ProfileID = "profile-b"

	for _, tc := range []struct {
		name string
		live *effectreadback.WorkloadPlan
		want error
	}{
		{"matching", &matching, nil},
		{"changed", &changed, ErrLaunchUnavailable},
		{"missing", nil, ErrLaunchUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			observing := make(chan struct{})
			liveRead := make(chan struct{})
			release := make(chan struct{})
			stopped := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- observeCorroboratedLaunch(ctx,
					func(context.Context) (*effectreadback.WorkloadPlan, error) { return approved, nil },
					func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
						select {
						case <-observing:
							close(liveRead)
							return tc.live, nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					},
					func(ctx context.Context, observed *effectreadback.WorkloadPlan) error {
						defer close(stopped)
						if observed != approved {
							return errors.New("observation used a different plan")
						}
						close(observing)
						select {
						case <-release:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					})
			}()
			select {
			case <-liveRead:
			case <-ctx.Done():
				t.Fatal("the live reader could not overlap with the observation")
			}
			if tc.want == nil {
				select {
				case err := <-result:
					t.Fatalf("returned before the observation completed: %v", err)
				default:
				}
				close(release)
			}
			select {
			case err := <-result:
				if !errors.Is(err, tc.want) || ctx.Err() != nil {
					t.Fatalf("observation returned %v (context %v), want %v", err, ctx.Err(), tc.want)
				}
			case <-ctx.Done():
				t.Fatal("corroboration did not complete before the deadline")
			}
			select {
			case <-stopped:
			default:
				t.Fatal("returned before the observation stopped")
			}
		})
	}
}

func TestCurrentLaunchCorroboratesParallelOpenings(t *testing.T) {
	approved := &effectreadback.WorkloadPlan{SnapshotID: "approval-a", ProfileID: "profile-a"}
	foreign := &effectreadback.WorkloadPlan{SnapshotID: "approval-a", ProfileID: "profile-b"}
	for _, tc := range []struct {
		name string
		live *effectreadback.WorkloadPlan
		want error
	}{
		{"matching", approved, nil},
		{"mismatch", foreign, ErrLaunchUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			liveStarted := make(chan struct{})
			approvedReady := make(chan struct{})
			observed, err := corroborateCurrentLaunch(ctx, func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
				select {
				case <-liveStarted:
					close(approvedReady)
					return approved, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}, func(ctx context.Context) (*effectreadback.WorkloadPlan, error) {
				close(liveStarted)
				select {
				case <-approvedReady:
					return tc.live, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			if ctx.Err() != nil || !errors.Is(err, tc.want) || (observed != nil) != (tc.want == nil) {
				t.Fatalf("opening returned %v, %v with context %v", observed, err, ctx.Err())
			}
		})
	}
}

func TestSameApprovedPlanComparesIdentityAndPayload(t *testing.T) {
	measured := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	approved := effectreadback.WorkloadPlan{
		Scope: statusevidence.Scope{Address: store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "app-a", EnvironmentID: "env-a"},
			AssignmentGeneration: 1, SpecRevision: 2, ProtectedTargetsDigest: "inventory-a"},
		Target:      store.FenceTarget{Kind: "workloads", TargetID: "slot-a"},
		ComponentID: "worker", ProfileID: "profile-a", SnapshotID: "approval-a", MeasuredAt: measured, ReadAt: measured.Add(time.Second),
		ClusterID: "cluster-a", NamespaceUID: "namespace-a", ServiceAccountUID: "service-account-a",
		VaultAuthMount: "auth/kubernetes", VaultRole: "role-a", VaultAudience: "audience-a",
		ACLDigest: "acl-a", LaunchPlanDigest: "launch-a", ProfileDigest: "profile-digest-a",
		Bindings: []statusevidence.Binding{{Kind: "config", ID: "config-a", Slot: "MODE", Version: "1"}},
		Render: []effectreadback.WorkloadRenderBinding{{Slot: "MODE", EnvName: "MODE", VaultDataPath: "iori/data/config-a/1",
			VaultKVVersion: 1, Key: "value", FileName: "mode"}},
	}
	live := approved
	live.MeasuredAt = measured.Add(time.Second)
	live.ReadAt = measured.Add(2 * time.Second)
	live.Bindings = slices.Clone(approved.Bindings)
	live.Render = slices.Clone(approved.Render)
	if !sameApprovedPlan(&approved, &live) {
		t.Fatal("the same approval should match across response clocks")
	}
	if sameApprovedPlan(nil, &live) || sameApprovedPlan(&approved, nil) {
		t.Fatal("an absent read must not match")
	}

	for _, test := range []struct {
		name   string
		change func(*effectreadback.WorkloadPlan)
	}{
		{"different approval", func(plan *effectreadback.WorkloadPlan) { plan.SnapshotID = "approval-b" }},
		{"different revision", func(plan *effectreadback.WorkloadPlan) { plan.Scope.SpecRevision++ }},
		{"different slot", func(plan *effectreadback.WorkloadPlan) { plan.Target.TargetID = "slot-b" }},
		{"different component", func(plan *effectreadback.WorkloadPlan) { plan.ComponentID = "worker-b" }},
		{"different profile", func(plan *effectreadback.WorkloadPlan) { plan.ProfileID = "profile-b" }},
		{"different cluster", func(plan *effectreadback.WorkloadPlan) { plan.ClusterID = "cluster-b" }},
		{"different namespace", func(plan *effectreadback.WorkloadPlan) { plan.NamespaceUID = "namespace-b" }},
		{"different ServiceAccount", func(plan *effectreadback.WorkloadPlan) { plan.ServiceAccountUID = "service-account-b" }},
		{"different Vault mount", func(plan *effectreadback.WorkloadPlan) { plan.VaultAuthMount = "auth/other" }},
		{"different Vault role", func(plan *effectreadback.WorkloadPlan) { plan.VaultRole = "role-b" }},
		{"different Vault audience", func(plan *effectreadback.WorkloadPlan) { plan.VaultAudience = "audience-b" }},
		{"different ACL", func(plan *effectreadback.WorkloadPlan) { plan.ACLDigest = "acl-b" }},
		{"different launch digest", func(plan *effectreadback.WorkloadPlan) { plan.LaunchPlanDigest = "launch-b" }},
		{"different profile digest", func(plan *effectreadback.WorkloadPlan) { plan.ProfileDigest = "profile-digest-b" }},
		{"different binding", func(plan *effectreadback.WorkloadPlan) { plan.Bindings[0].Version = "2" }},
		{"different render data", func(plan *effectreadback.WorkloadPlan) { plan.Render[0].VaultKVVersion = 2 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := live
			changed.Bindings = slices.Clone(live.Bindings)
			changed.Render = slices.Clone(live.Render)
			test.change(&changed)
			if sameApprovedPlan(&approved, &changed) {
				t.Fatal("the changed approval matched")
			}
		})
	}
	approved.SnapshotID = ""
	live.SnapshotID = ""
	if sameApprovedPlan(&approved, &live) {
		t.Fatal("approval identity is required")
	}
}

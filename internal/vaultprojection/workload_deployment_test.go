// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkloadDeploymentInventoryDistinguishesAbsenceFromUncertainty(t *testing.T) {
	for _, tc := range []struct {
		name       string
		edit       func(*testing.T, *workloadDeploymentFixture)
		planReads  int
		includeACL bool
		wantErr    error
	}{
		{name: "active corroborated plan", planReads: 1, includeACL: true},
		{name: "target moving through barrier", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.target.Target.Mode = "pending_barrier"
		}},
		{name: "target plan outdated", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.target.PlanState = "outdated"
		}},
		{name: "slot removed from current target inventory", edit: func(t *testing.T, f *workloadDeploymentFixture) {
			f.setProtectedTargets(t, store.FenceTarget{Kind: "workloads", TargetID: "workloads-b"})
		}},
		{name: "target inventory digest contradicted", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.target.Target.Mode = "pending_barrier"
			f.target.ProtectedTargetsDigest = journalTestDigest("b")
		}, wantErr: ErrProjectionUnavailable},
		{name: "target read unavailable", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.targetErr = errors.New("target unavailable")
		}, wantErr: ErrProjectionUnavailable},
		{name: "confirmed missing live profile", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.live = nil
		}, planReads: 1},
		{name: "unavailable live profile despite approved plan", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.liveErr = errors.New("profile unavailable")
		}, planReads: 1, wantErr: ErrProjectionUnavailable},
		{name: "live profile contradicts approved plan", edit: func(_ *testing.T, f *workloadDeploymentFixture) {
			f.live.ACLDigest = journalTestDigest("b")
		}, planReads: 1, wantErr: ErrProjectionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadDeploymentFixture(t)
			if tc.edit != nil {
				tc.edit(t, fixture)
			}
			slot := fixture.reader.slot
			base := &reconcileTestSource{key: slot.key, rules: []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}}
			inventory, err := NewWorkloadInventory(base, slot)
			if err != nil {
				t.Fatal(err)
			}
			desired, err := inventory.ReadDesired(t.Context(), slot.key)
			want := Desired{}
			wantIAMReads := 0
			if tc.wantErr == nil {
				want = Desired{Key: slot.key, EntityID: projectionEntity, Rules: slices.Clone(base.rules)}
				if tc.includeACL {
					want.Rules = append(want.Rules, vaultgrant.ACLProfile{Path: secondRulePath, Capability: "read"})
					wantIAMReads = 1
				}
			}
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(desired, want) {
				t.Fatalf("desired ACL = %+v, error = %v, want %+v, %v", desired, err, want, tc.wantErr)
			}
			if len(fixture.plansRead) != tc.planReads || len(fixture.profilesRead) != tc.planReads || len(fixture.requests) != wantIAMReads {
				t.Fatalf("approval reads = %d, live reads = %d, IAM reads = %d", len(fixture.plansRead), len(fixture.profilesRead), len(fixture.requests))
			}
		})
	}
}

func TestWorkloadDeploymentProjectionRechecksActiveTargetAndFence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		afterACL  func(*workloadDeploymentFixture)
		wantProof bool
		wantFence int
	}{
		{name: "proof confirms exact active profile", wantProof: true, wantFence: 2},
		{name: "placement closes during ACL read", afterACL: func(f *workloadDeploymentFixture) {
			f.target.Target.Mode = "pending_barrier"
		}, wantFence: 1},
		{name: "fence inventory changes during ACL read", afterACL: func(f *workloadDeploymentFixture) {
			f.fenceDigest = journalTestDigest("b")
		}, wantFence: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadDeploymentFixture(t)
			if tc.afterACL != nil {
				fixture.native.afterRead = func() { tc.afterACL(fixture) }
			}
			got, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query)
			if err != nil || (got != nil) != tc.wantProof {
				t.Fatalf("workload projection = %+v, error = %v", got, err)
			}
			if got != nil {
				applied := vaultgrant.AppliedProjection{Revision: "5", Digest: fixture.journal.revision.Digest}
				if want := (workloadfederation.WorkloadProjection{Query: fixture.query, Expected: applied, Applied: applied}); *got != want {
					t.Fatalf("workload projection = %+v, want %+v", *got, want)
				}
			}
			plan, pin := fixture.approved, fixture.reader.slot.pin
			planQuery := effectreadback.WorkloadPlanQuery{Scope: plan.Scope, ProtectedTargets: []store.FenceTarget{plan.Target}, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID}
			liveQuery := effectreadback.WorkloadProfileQuery{InstallationID: fixture.query.Scope.InstallationID,
				Scope: plan.Scope, Target: plan.Target, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID}
			fenceQuery := effectreadback.WorkloadFenceQuery{InstallationID: liveQuery.InstallationID, Scope: liveQuery.Scope, Target: liveQuery.Target}
			if len(fixture.plansRead) != tc.wantFence || len(fixture.profilesRead) != tc.wantFence || len(fixture.fencesRead) != tc.wantFence {
				t.Fatalf("approval reads = %d, live reads = %d, fence reads = %d", len(fixture.plansRead), len(fixture.profilesRead), len(fixture.fencesRead))
			}
			for i, fence := range fixture.fencesRead {
				if fence != fenceQuery || fixture.profilesRead[i] != liveQuery || !reflect.DeepEqual(fixture.plansRead[i], planQuery) {
					t.Fatalf("foreign scope on observation %d", i)
				}
			}
		})
	}
}

func TestWorkloadDeploymentProjectionLogsOnlyFailureStageAndReason(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for _, tc := range []struct {
		name      string
		edit      func(*workloadDeploymentFixture, context.CancelFunc)
		wantProof bool
		wantErr   error
		stage     string
		reason    string
	}{
		{name: "confirmed", wantProof: true},
		{name: "authoritatively missing", edit: func(f *workloadDeploymentFixture, _ context.CancelFunc) { f.live = nil }},
		{name: "applied ACL missing", edit: func(f *workloadDeploymentFixture, _ context.CancelFunc) { f.native.policy = "" },
			wantErr: ErrProjectionNotReady, stage: "applied-acl", reason: "not-ready"},
		{name: "target unavailable after reading ACL", edit: func(f *workloadDeploymentFixture, _ context.CancelFunc) {
			f.native.afterRead = func() { f.targetErr = errors.New("private target URL and DSN") }
		}, wantErr: ErrProjectionUnavailable, stage: "closing-snapshot", reason: "unavailable"},
		{name: "canceled during ACL read", edit: func(f *workloadDeploymentFixture, cancel context.CancelFunc) {
			f.native.afterRead = cancel
		}, wantErr: ErrProjectionUnavailable, stage: "applied-acl", reason: "canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadDeploymentFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.edit != nil {
				tc.edit(fixture, cancel)
			}
			logs.Reset()
			proof, err := fixture.reader.ReadWorkloadProjection(ctx, fixture.query)
			if !errors.Is(err, tc.wantErr) || (proof != nil) != tc.wantProof {
				t.Fatalf("projection = %v, err = %v", proof, err)
			}
			if tc.wantErr == nil {
				if logs.Len() != 0 {
					t.Fatal("verified or missing projection logged a failure")
				}
				return
			}
			var event map[string]string
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("expected one structured projection diagnostic: %v", err)
			}
			delete(event, slog.TimeKey)
			want := map[string]string{
				slog.LevelKey: "WARN", slog.MessageKey: "Iori legacy workload projection failed",
				"stage": tc.stage, "reason": tc.reason,
			}
			if !maps.Equal(event, want) {
				t.Fatalf("projection diagnostic fields did not match the allowlist: want %v", want)
			}
		})
	}
}

type workloadDeploymentFixture struct {
	*workloadProjectionFixture
	target       *ioriv1.ControllerTarget
	approved     *effectreadback.WorkloadPlan
	live         *effectreadback.WorkloadPlan
	targetErr    error
	liveErr      error
	fenceDigest  string
	plansRead    []effectreadback.WorkloadPlanQuery
	profilesRead []effectreadback.WorkloadProfileQuery
	fencesRead   []effectreadback.WorkloadFenceQuery
}

func newWorkloadDeploymentFixture(t *testing.T) *workloadDeploymentFixture {
	t.Helper()
	base := newWorkloadProjectionFixture(t)
	config, pin := base.reader.slot.config, base.reader.slot.pin
	pin.OwnerID, pin.TargetID, pin.ControllerID = "workload-owner", "workloads-a", ""
	plan := base.delivery.Profile
	plan.Target = store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID}
	plan.SnapshotID = "approved-profile"
	fixture := &workloadDeploymentFixture{workloadProjectionFixture: base, approved: plan, fenceDigest: journalTestDigest("c")}
	address, revision := pin.Address, plan.Scope.SpecRevision
	fixture.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: plan.Scope.AssignmentGeneration, Revision: &revision,
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: revision, Spec: &ioriv1.ApplicationSpec{}, SpecDigest: journalTestDigest("d")},
	}
	fixture.setProtectedTargets(t, plan.Target)
	plan.Scope.ProtectedTargetsDigest = fixture.target.ProtectedTargetsDigest
	live := *plan
	live.MeasuredAt, live.ReadAt = time.Now(), time.Now()
	fixture.live = &live
	fixture.query.Job = workloadgrant.JobProvenance{}
	fixture.query.FenceTargetID, fixture.query.FenceInventoryDigest = pin.TargetID, fixture.fenceDigest
	fixture.query.ProtectedTargetsDigest = plan.Scope.ProtectedTargetsDigest
	slot, err := NewDeploymentWorkloadSlot(config, pin, fixture, fixture, fixture, fixture, fixture, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture.reader, err = NewWorkloadReader(slot, fixture.reader.applied)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *workloadDeploymentFixture) setProtectedTargets(t *testing.T, target store.FenceTarget) {
	t.Helper()
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{target})
	if !ok {
		t.Fatal("invalid target inventory fixture")
	}
	f.target.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: target.Kind, TargetId: target.TargetID}}
	f.target.ProtectedTargetsDigest = digest
}

func (f *workloadDeploymentFixture) GetTarget(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if environment != f.target.Target.Address.EnvironmentId {
		return nil, errors.New("foreign environment")
	}
	return f.target, f.targetErr
}

func (f *workloadDeploymentFixture) ReadWorkloadPlan(_ context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	f.plansRead = append(f.plansRead, query)
	return f.approved, nil
}

func (f *workloadDeploymentFixture) ReadWorkloadProfile(_ context.Context, query effectreadback.WorkloadProfileQuery) (*effectreadback.WorkloadPlan, error) {
	f.profilesRead = append(f.profilesRead, query)
	return f.live, f.liveErr
}

func (f *workloadDeploymentFixture) ReadWorkloadFence(_ context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	f.fencesRead = append(f.fencesRead, query)
	now := time.Now()
	return effectreadback.WorkloadFenceObservation{InventoryDigest: f.fenceDigest, SnapshotID: "live-fence", MeasuredAt: now, ReadAt: now}, nil
}

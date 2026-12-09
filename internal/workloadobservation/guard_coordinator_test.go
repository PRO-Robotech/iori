// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type guardCoordinatorFixture struct {
	graphFixture
	trace        []string
	target       *ioriv1.ControllerTarget
	targetErr    error
	readEpochErr error
	deadline     time.Time
	openings     []walauthority.ObservationOpening
	accepted     map[uint16]walauthority.ObservationClaim
}

func (f *guardCoordinatorFixture) BoundController() (string, string) {
	return f.scope.Target.ControllerID, f.scope.Target.Scope.Address.AccountID
}

func (f *guardCoordinatorFixture) GetTarget(ctx context.Context, id string) (*ioriv1.ControllerTarget, error) {
	f.trace = append(f.trace, "target")
	if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(f.deadline) || id != f.scope.Target.Scope.Address.EnvironmentID {
		return nil, errors.New("unexpected target request")
	}
	return f.target, f.targetErr
}

func (f *guardCoordinatorFixture) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	f.trace = append(f.trace, "epoch")
	return walauthority.ObservationEpoch{}, f.readEpochErr
}

func (f *guardCoordinatorFixture) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch) (walauthority.ObservationWindow, error) {
	f.trace = append(f.trace, "begin")
	f.openings = slices.Clone(openings)
	f.window.ID = uuid.New()
	// Simulate a confirmed conflict at the first choice.
	f.window.ObservationOpening = openings[1]
	return f.window, nil
}

func (f *guardCoordinatorFixture) Claim(ctx context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	return f.journal.Claim(ctx, window, step, binding, predecessors)
}

func (f *guardCoordinatorFixture) SealOnce(ctx context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, result [32]byte) error {
	f.trace = append(f.trace, "seal")
	return f.journal.SealOnce(ctx, window, claims, result)
}

func newGuardCoordinatorFixture(t *testing.T) (*guardCoordinatorFixture, *GuardCoordinator, workloadgrant.Request) {
	t.Helper()
	f := &guardCoordinatorFixture{graphFixture: newGraphFixture(t)}
	f.journal.now = time.Now().Truncate(time.Millisecond)
	f.deadline = f.journal.now.Add(vaultkv.MaxOperationTime)
	pin := f.scope.Target
	address := pin.Scope.Address
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: pin.WorkloadTargetID}})
	if !ok {
		t.Fatal("invalid test inventory")
	}
	f.target = &ioriv1.ControllerTarget{PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		}, Generation: pin.Scope.AssignmentGeneration, Revision: proto.Int64(pin.Scope.SpecRevision)},
		Current:          &ioriv1.SpecSnapshot{Revision: pin.Scope.SpecRevision, SpecDigest: pin.SpecDigest, NormalizationVersion: pin.NormalizationVersion},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: pin.WorkloadTargetID}}, ProtectedTargetsDigest: digest,
	}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth}
	config := GuardCoordinatorConfig{Key: workloadfence.Key{InstallationID: "installation-a", OwnerID: "owner-a",
		Address: address, TargetID: pin.WorkloadTargetID}, ClusterID: pin.ClusterID, ControllerID: pin.ControllerID,
		ComponentID: pin.ComponentID, Endpoint: endpoint, Slots: 2, Targets: f, Journal: f, Graph: f.ObservationGraph,
		Selectors: func(_ ObservationTarget, scope GuardReadScope) ([]string, error) {
			scope.Keys[0] = "replacement"
			return f.selectors, nil
		},
	}
	coordinator, err := NewGuardCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	coordinator.now = func() time.Time { return f.journal.now }
	req := workloadgrant.Request{
		AttemptID: uuid.NewString(), StartedAt: f.journal.now, Deadline: f.deadline, Endpoint: endpoint,
		Reference: workloaddelivery.Reference{Path: "kv/data/config", Version: "1"}, Keys: []string{"A"},
		Approval: workloadgrant.Approval{FenceTargetID: pin.WorkloadTargetID, Scope: workloaddelivery.Scope{
			InstallationID: config.Key.InstallationID, ClusterID: pin.ClusterID,
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			ComponentID: pin.ComponentID, NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(),
			ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest, LaunchPlanDigest: receiptTestDigest("a"),
			AssignmentGeneration: "5", Revision: "7",
		}},
	}
	return f, coordinator, req
}

func TestGuardCoordinatorOrdersEpochAndTargetAroundReceipts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		modify    func(*guardCoordinatorFixture)
		want      bool
		err       error
		afterSeal []string
	}{
		{"winner", func(*guardCoordinatorFixture) {}, true, nil, []string{"target", "epoch"}},
		{"losing CAS", func(f *guardCoordinatorFixture) { f.journal.sealed = true }, false, walauthority.ErrObservationConflict, nil},
		{"unconfirmed CAS", func(f *guardCoordinatorFixture) { f.journal.err = walauthority.ErrObservationUnavailable }, false,
			walauthority.ErrObservationUnavailable, nil},
		{"closing RPC failure", func(f *guardCoordinatorFixture) { f.targetErr = errors.New("closing role unavailable") }, false,
			walauthority.ErrObservationUnavailable, []string{"target"}},
		{"trusted build policy changed", func(f *guardCoordinatorFixture) {
			f.target.TrustedBuildState = &ioriv1.TrustedBuildState{Generation: 10}
		}, false, nil, []string{"target"}},
		{"closing epoch unavailable", func(f *guardCoordinatorFixture) { f.readEpochErr = errors.New("etcd unavailable") },
			false, walauthority.ErrObservationUnavailable, []string{"target", "epoch"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, req := newGuardCoordinatorFixture(t)
			observation, err := c.Begin(t.Context(), req, f.scope.ProofDigest)
			if err != nil {
				t.Fatal(err)
			}
			if req.Keys[0] != "A" || observation.Target() == f.target {
				t.Fatal("verified keys or the admitted target share mutable storage")
			}
			first, chosen := f.openings[0], f.openings[1]
			if first.Slot == chosen.Slot || first.ScopeDigest == chosen.ScopeDigest || first.Partition != chosen.Partition ||
				observation.Bound().window.ObservationOpening != chosen {
				t.Fatal("alternate quota slot was not bound to its own opening")
			}
			f.bound = observation.Bound()
			one, two := f.claim(t, 1), f.claim(t, 2)
			three := f.claim(t, 3, one, two)
			four := f.claim(t, 4, three)
			tc.modify(f)
			got, err := c.SealAndCheckTarget(t.Context(), observation, []ObservationOutcome{one, two, three, four})
			wantTrace := append([]string{"epoch", "target", "begin", "seal"}, tc.afterSeal...)
			if got != tc.want || err != tc.err || !slices.Equal(f.trace, wantTrace) {
				t.Fatalf("result=%v err=%v order=%v, want %v %v %v", got, err, f.trace, tc.want, tc.err, wantTrace)
			}
		})
	}
}

func TestGuardCoordinatorDoesNotOpenWithoutOrdinaryTarget(t *testing.T) {
	f, c, req := newGuardCoordinatorFixture(t)
	f.targetErr = errors.New("controller no longer can read the target")
	if _, err := c.Begin(t.Context(), req, f.scope.ProofDigest); err != walauthority.ErrObservationUnavailable ||
		!slices.Equal(f.trace, []string{"epoch", "target"}) {
		t.Fatalf("opening without trusted target: order=%v err=%v", f.trace, err)
	}
	req.Endpoint.KVMount = "other"
	if _, err := c.Begin(t.Context(), req, f.scope.ProofDigest); err != walauthority.ErrObservationInvalid ||
		!slices.Equal(f.trace, []string{"epoch", "target"}) {
		t.Fatalf("foreign mount reached the journal: order=%v err=%v", f.trace, err)
	}
}

func TestGuardCoordinatorPinsSharedQuotaAndEffectiveDeadline(t *testing.T) {
	f, c, req := newGuardCoordinatorFixture(t)
	config := c.config
	config.Key.Address.EnvironmentID = "ien-00000000000000002"
	config.Endpoint.KVMount = "another"
	otherEnvironment, err := NewGuardCoordinator(config)
	if err != nil || otherEnvironment.partition != c.partition {
		t.Fatalf("another Environment or mount split the same controller quota: %v", err)
	}
	config.Key.Address.ProjectID = "project-b"
	otherProject, err := NewGuardCoordinator(config)
	if err != nil || otherProject.partition == c.partition {
		t.Fatalf("another project reused the quota: %v", err)
	}
	config.ControllerID = "other-controller"
	if _, err := NewGuardCoordinator(config); err != walauthority.ErrObservationInvalid {
		t.Fatalf("different installed controller credential admitted: %v", err)
	}
	f.deadline = req.Deadline.Add(-200 * time.Millisecond)
	ctx, cancel := context.WithDeadline(t.Context(), f.deadline)
	defer cancel()
	observation, err := c.Begin(ctx, req, f.scope.ProofDigest)
	if err != nil || !observation.Bound().window.Deadline.Equal(f.deadline) {
		t.Fatalf("opening extended the caller's deadline: %v", err)
	}
}

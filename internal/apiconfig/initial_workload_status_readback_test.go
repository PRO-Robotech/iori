// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInitialWorkloadStatusReadbackChecksPlacementProfileAndCurrentFence(t *testing.T) {
	for _, test := range []struct {
		name            string
		change          func(*initialStatusFixture)
		reads, fences   int
		complete, fails bool
	}{
		{name: "ready in a foreign Account", reads: 1, fences: 1, complete: true},
		{name: "ready on another accepted component", reads: 1, fences: 1, complete: true, change: func(f *initialStatusFixture) {
			f.query.Spec.Spec.Components[0].ComponentId = "another-component"
			f.query.Spec.ComponentFingerprints[0].ComponentId = "another-component"
			f.report.Components[0].ComponentId = "another-component"
		}},
		{name: "different Deployment lifetime", reads: 1, fences: 1, fails: true, change: func(f *initialStatusFixture) {
			f.identity.DeploymentUID = "another-deployment"
		}},
		{name: "different Namespace lifetime", reads: 1, fences: 1, fails: true, change: func(f *initialStatusFixture) {
			f.identity.NamespaceUID = "another-namespace"
		}},
		{name: "fence unavailable", reads: 1, fences: 1, fails: true, change: func(f *initialStatusFixture) {
			f.fenceErr = errors.New("observation unavailable")
		}},
		{name: "foreign cluster", reads: 1, fails: true, change: func(f *initialStatusFixture) {
			f.point.Instances[0].Backend.ClusterID = "foreign-cluster"
		}},
		{name: "unconfirmed launch profile", reads: 1, fails: true, change: func(f *initialStatusFixture) {
			f.point.Instances[0].ProfileDigest = ""
		}},
		{name: "different observation point", reads: 1, fails: true, change: func(f *initialStatusFixture) {
			f.point.ValidFrom = f.point.ValidFrom.Add(-time.Millisecond)
		}},
		{name: "profile peer unavailable", reads: 1, fails: true, change: func(f *initialStatusFixture) {
			f.readErr = errors.New("effect owner unavailable")
		}},
		{name: "historical immutable evidence", reads: 1, change: func(f *initialStatusFixture) {
			f.query.DesiredRevision++
			f.point.Instances[0].ProfileDigest = ""
		}},
		{name: "superseding assignment", fails: true, change: func(f *initialStatusFixture) { f.report.AssignmentGeneration++ }},
		{name: "wrong inventory digest", fails: true, change: func(f *initialStatusFixture) {
			f.query.ProtectedTargetsDigest = f.point.Instances[0].ProfileDigest
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newInitialStatusFixture(t)
			if test.change != nil {
				test.change(f)
			}
			result, err := statusevidence.Evaluate(t.Context(), f.evidence, f.query, f.report)
			if (err != nil) != test.fails || (f.query.DesiredRevision == f.report.SpecRevision && result.Complete != test.complete) ||
				f.reads != test.reads || f.fences != test.fences {
				t.Fatalf("unexpected result: complete=%v reads=%d fences=%d err=%v", result.Complete, f.reads, f.fences, err)
			}
		})
	}
}

func TestInitialWorkloadStatusReadbackKeepsLegacyVerifierForOtherPlacements(t *testing.T) {
	for _, standard := range []bool{false, true} {
		f := newInitialStatusFixture(t)
		f.query.InitialWorkloadPlacement = standard
		if standard {
			f.query.Address.AccountID = f.evidence.placement.homeAccount
		}
		fallbackReads, fallbackVerifies := 0, 0
		f.evidence.fallback = callbackStatusEvidence{
			read: func(_ context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
				fallbackReads++
				return statusevidence.ReadResult{Scope: request.Scope, Items: []statusevidence.ReadEvidence{f.point}}, nil
			},
			verify: func(_ context.Context, query statusevidence.CurrentWorkload) error {
				fallbackVerifies++
				if query.InitialWorkloadPlacement != standard {
					t.Fatalf("the evaluator lost the stored placement flag: %+v", query)
				}
				return statusevidence.ErrCurrentWorkloadMismatch
			},
		}
		if result, err := statusevidence.Evaluate(t.Context(), f.evidence, f.query, f.report); err == nil || result.Complete ||
			fallbackReads != 1 || fallbackVerifies != 1 || f.reads != 0 || f.fences != 0 {
			t.Fatalf("legacy placement was diverted: result=%+v read=%d verify=%d err=%v", result, fallbackReads, fallbackVerifies, err)
		}
	}
}

type callbackStatusEvidence struct {
	read   func(context.Context, statusevidence.ReadRequest) (statusevidence.ReadResult, error)
	verify func(context.Context, statusevidence.CurrentWorkload) error
}

func (a callbackStatusEvidence) ReadStatusEvidence(ctx context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	return a.read(ctx, request)
}

func (a callbackStatusEvidence) VerifyCurrentWorkload(ctx context.Context, query statusevidence.CurrentWorkload) error {
	return a.verify(ctx, query)
}

type initialStatusFixture struct {
	evidence          *installationWorkloadStatusEvidence
	query             statusevidence.Query
	report            *ioriv1.StatusReport
	point             statusevidence.ReadEvidence
	identity          workloadfence.WorkloadIdentity
	readErr, fenceErr error
	reads, fences     int
}

func newInitialStatusFixture(t *testing.T) *initialStatusFixture {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Millisecond)
	image := "sha256:" + strings.Repeat("a", 64)
	fingerprint := "sha256:" + strings.Repeat("b", 64)
	profileDigest := "sha256:" + strings.Repeat("c", 64)
	target := store.FenceTarget{Kind: "workloads", TargetID: "installation-workload"}
	targets, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{target})
	f := &initialStatusFixture{
		query: statusevidence.Query{
			Address: store.Address{AccountID: "tenant-account", ProjectID: "tenant-project",
				ApplicationID: effectTestApplication, EnvironmentID: effectTestEnvironment},
			Spec: &ioriv1.SpecSnapshot{Revision: 2, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{
				ComponentId: "worker", Kind: "worker", Image: "registry.example/worker@" + image, Replicas: proto.Int32(1),
			}}}, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "worker", Fingerprint: fingerprint}}},
			DesiredRevision: 2, ControllerSubjectID: "installed-controller", InitialWorkloadPlacement: true,
			ProtectedTargets: targets, ProtectedTargetsDigest: digest, Now: at,
		},
		report: &ioriv1.StatusReport{AssignmentGeneration: 1, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(at),
			Components: []*ioriv1.ComponentObservation{{ComponentId: "worker", Kind: "worker", State: "ready", ReadyInstances: []*ioriv1.InstanceEvidence{{
				InstanceId: "ready-pod", Revision: 2, ImageDigest: image, RuntimeImageDigest: image, AppliedFingerprint: fingerprint,
			}}}},
		},
		point: statusevidence.ReadEvidence{ID: "i1", Kind: statusevidence.KindInstances, Target: target,
			Result: statusevidence.Confirmed, SnapshotID: "installation-snapshot", MeasuredAt: at, ReadAt: at, ValidFrom: at, ValidThrough: at,
			Instances: []statusevidence.Instance{{
				InstanceID: "ready-pod", Backend: statusevidence.Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: "ready-pod"},
				WorkloadUID: "deployment", Generation: 1, Revision: 2, Ready: true, RuntimeImageVerified: true,
				ImageDigest: image, RuntimeImageDigest: image, AppliedFingerprint: fingerprint,
				ProfileID: "native-profile", ProfileDigest: profileDigest,
			}},
		},
		identity: workloadfence.WorkloadIdentity{ClusterID: "cluster", NamespaceUID: "namespace", DeploymentUID: "deployment", ServiceAccountUID: "sa"},
	}
	f.evidence = &installationWorkloadStatusEvidence{
		placement: installationStatusPlacement{homeAccount: "installation-account", target: target},
		cluster:   "cluster", installation: "installation", controller: f.query.ControllerSubjectID,
		profileID: "native-profile", profileDigest: profileDigest,
		readback: callbackStatusEvidence{read: func(_ context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
			f.reads++
			if request.Scope.Address != f.query.Address || request.Items[0].ComponentID != f.report.Components[0].ComponentId ||
				!request.Items[0].ObservedAt.Equal(at) || !request.InitialWorkloadPlacement {
				t.Fatalf("unexpected protected selection: %+v", request)
			}
			return statusevidence.ReadResult{Scope: request.Scope, Items: []statusevidence.ReadEvidence{f.point}}, f.readErr
		}},
		fence: callbackInstallationFence(func(_ context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
			f.fences++
			if query.InstallationID != "installation" || query.Target != target || query.Scope.Address != f.query.Address ||
				query.Scope.AssignmentGeneration != 1 || query.Scope.SpecRevision != 2 || query.Scope.ProtectedTargetsDigest != digest {
				t.Fatalf("unexpected live fence selection: %+v", query)
			}
			return effectreadback.WorkloadFenceObservation{WorkloadIdentity: f.identity}, f.fenceErr
		}),
	}
	return f
}

type callbackInstallationFence func(context.Context, effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error)

func (f callbackInstallationFence) ReadWorkloadFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	return f(ctx, query)
}

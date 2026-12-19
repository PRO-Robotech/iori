//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestOrdinaryStatusSignalsPriorityCompletionOnlyForAcceptedReadiness(t *testing.T) {
	for _, tc := range []struct {
		name        string
		partial     bool
		result      string
		sendErr     error
		wantSignals int
	}{
		{name: "accepted ready", result: store.ResultAccepted, wantSignals: 1},
		{name: "accepted pending", partial: true, result: store.ResultAccepted},
		{name: "historical ready", result: store.ResultAcceptedHistory},
		{name: "unconfirmed ready", sendErr: errTransportLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			observer := attachOrdinaryStatus(t, f, "test-workloads", "worker", "worker")
			if tc.partial {
				observer.instanceIDs = observer.instanceIDs[:1]
			}
			signals := 0
			f.enrollment.observeReady = func(pair, time.Time) { signals++ }
			timing := &installationAttemptTiming{dispatchedAt: time.Now()}
			f.enrollment.installationTiming = timing
			f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
				if tc.sendErr != nil {
					return nil, tc.sendErr
				}
				return statusReply(t, f, request, time.Now().UTC().Truncate(time.Millisecond), tc.result, nil), nil
			})
			f.restart()
			f.poll(tc.sendErr)
			if signals != tc.wantSignals {
				t.Fatalf("readiness completion signaled %d times, want %d", signals, tc.wantSignals)
			}
			if timing.reportCount != 1 || timing.reportStartedAt.Before(timing.dispatchedAt) ||
				timing.reportAcceptedAt.IsZero() == (tc.result == store.ResultAccepted) {
				t.Fatalf("incorrect timing for status acknowledgement: %+v", timing)
			}
		})
	}
}

func TestOrdinaryStatusReportsWindowAndReplaysAfterLostReply(t *testing.T) {
	for _, kind := range []string{"worker", "web"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			observer := attachOrdinaryStatus(t, f, "test-workloads", kind, kind)
			var original *ioriv1.ReportStatusRequest
			var originalKey string
			var accepted []pair
			f.enrollment.observeReady = func(p pair, _ time.Time) { accepted = append(accepted, p) }
			calls := 0
			f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
				calls++
				report := request.GetReport()
				row := routedReportComponent(t, report, kind)
				if original == nil {
					if !report.GetObservedAt().AsTime().Equal(observer.at) || report.GetSequence() != 1 ||
						row.GetKind() != kind || row.GetState() != "ready" || len(row.GetReadyInstances()) != 2 || row.GetRoute() != nil {
						t.Fatalf("unexpected ordinary report: %v", report)
					}
					saved, err := f.journal.loadStatus(f.enrollment)
					if err != nil || saved == nil || saved.Pending == nil || saved.Pending.Key != key {
						t.Fatalf("report preceded the journal: saved=%+v err=%v", saved, err)
					}
					original, originalKey = proto.CloneOf(request), key
					return nil, errTransportLost
				}
				if key != originalKey || !proto.Equal(request, original) {
					t.Fatal("ordinary report changed on replay")
				}
				return statusReply(t, f, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
			})
			f.restart()
			f.poll(errTransportLost)
			if len(accepted) != 0 {
				t.Fatal("lost reply marked ready")
			}
			observer.beginErr = errOrdinaryStatusEvidence
			f.restart()
			fresh, err := f.controller.readTarget(t.Context(), f.enrollment)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.controller.reportObservations(t.Context(), f.enrollment, fresh, nil); err != nil {
				t.Fatal(err)
			}
			if len(accepted) != 1 || accepted[0] != fresh.pair {
				t.Fatalf("accepted replay signaled %v, want %v", accepted, fresh.pair)
			}
			if calls != 2 || observer.begins != 1 || observer.finishes != 1 || observer.reads != 1 {
				t.Fatalf("replay started another capture: reports=%d observer=%+v", calls, observer)
			}
		})
	}
}

func TestOrdinaryStatusResamplesOnlyAfterDurableStaleReplay(t *testing.T) {
	for _, tc := range []struct {
		name       string
		replayErr  error
		unresolved bool
	}{
		{"lost accepted reply", nil, false},
		{"owner confirmed expiry", apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/report/components/0/readyInstances", "VALIDATION", "expired"), false},
		{"readback still unavailable", apierror.Dependency(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			observer := attachOrdinaryStatus(t, f, "test-workloads", "worker", "worker")
			var original *ioriv1.ReportStatusRequest
			var originalKey string
			calls, signals := 0, 0
			f.enrollment.observeReady = func(pair, time.Time) {
				signals++
				if calls != 3 {
					t.Fatalf("stale report signaled fresh readiness at attempt %d", calls)
				}
			}
			f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, req *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
				calls++
				switch calls {
				case 1:
					original, originalKey = proto.CloneOf(req), key
					return nil, errTransportLost
				case 2:
					if key != originalKey || !proto.Equal(req, original) || observer.begins != 1 {
						t.Fatal("resampled before resolving the previous request")
					}
					if tc.replayErr != nil {
						return nil, tc.replayErr
					}
				case 3:
					before, after := original.GetReport(), req.GetReport()
					if tc.unresolved || key == originalKey || after.GetSequence() != before.GetSequence()+1 ||
						!after.GetObservedAt().AsTime().After(before.GetObservedAt().AsTime()) {
						t.Fatal("new observation reused coordinates or followed an unresolved report")
					}
				default:
					t.Fatal("unexpected additional report")
				}
				return statusReply(t, f, req, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
			})
			f.restart()
			f.poll(errTransportLost)
			f.restart()
			fresh, err := f.controller.readTarget(t.Context(), f.enrollment)
			if err != nil {
				t.Fatal(err)
			}
			// Exercise the exact freshness boundary without sleeping or
			// changing the actual clock used by the new sampler.
			checked := false
			f.controller.now = func() time.Time {
				if calls == 2 && !checked {
					checked = true
					return original.GetReport().GetObservedAt().AsTime().Add(statusevidence.Freshness)
				}
				return time.Now()
			}
			err = f.controller.reportObservations(t.Context(), f.enrollment, fresh, nil)
			saved, loadErr := f.journal.loadStatus(f.enrollment)
			if loadErr != nil || saved == nil {
				t.Fatalf("load status: %v", loadErr)
			}
			if tc.unresolved {
				if !errors.Is(err, tc.replayErr) || calls != 2 || signals != 0 || observer.begins != 1 ||
					saved.Pending == nil || saved.Pending.Key != originalKey || saved.Sequence != 0 {
					t.Fatalf("unresolved replay advanced: calls=%d signals=%d err=%v", calls, signals, err)
				}
			} else if err != nil || calls != 3 || signals != 1 || observer.begins != 2 || saved.Pending != nil || saved.Sequence != 2 {
				t.Fatalf("replay did not refresh in the same pass: calls=%d signals=%d err=%v", calls, signals, err)
			}
		})
	}
}

func TestOrdinaryStatusRejectsUncorroboratedEvidence(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ordinaryStatusFixture)
	}{
		{"foreign opening", func(f *ordinaryStatusFixture) {
			f.changeWindow = func(w *OrdinaryStatusWindow) { w.Scope.Address.ProjectID = "foreign" }
		}},
		{"expired opening", func(f *ordinaryStatusFixture) {
			f.changeWindow = func(w *OrdinaryStatusWindow) { w.ExpiresAt = time.Now().Add(-time.Second) }
		}},
		{"foreign evidence target", func(f *ordinaryStatusFixture) {
			f.changeReceipt = func(r *OrdinaryStatusReceipt) { r.TargetID = "foreign-target" }
		}},
		{"stale receipt revision", func(f *ordinaryStatusFixture) {
			f.changeReceipt = func(r *OrdinaryStatusReceipt) { r.Scope.SpecRevision-- }
		}},
		{"different receipt point", func(f *ordinaryStatusFixture) {
			f.changeReceipt = func(r *OrdinaryStatusReceipt) { r.ObservedAt = r.ObservedAt.Add(time.Millisecond) }
		}},
		{"uncorroborated snapshot ID", func(f *ordinaryStatusFixture) {
			f.changeSnapshot = func(s *effectreadback.WorkloadSnapshot) { s.SnapshotID = "different-snapshot" }
		}},
		{"foreign snapshot scope", func(f *ordinaryStatusFixture) {
			f.changeSnapshot = func(s *effectreadback.WorkloadSnapshot) { s.Scope.ProtectedTargetsDigest = testWorkloadDigest("f") }
		}},
		{"different snapshot point", func(f *ordinaryStatusFixture) {
			f.changeSnapshot = func(s *effectreadback.WorkloadSnapshot) { s.ValidFrom = s.ValidFrom.Add(-time.Millisecond) }
		}},
		{"foreign Deployment", func(f *ordinaryStatusFixture) {
			f.changeFacts = func(in *effectreadback.NativeWorkloadSnapshotInput) {
				in.Instances[0].WorkloadUID = "foreign-deployment"
			}
		}},
		{"different applied fingerprint", func(f *ordinaryStatusFixture) {
			f.changeFacts = func(in *effectreadback.NativeWorkloadSnapshotInput) {
				in.Instances[0].AppliedFingerprint = testWorkloadDigest("f")
			}
		}},
		{"different declared image", func(f *ordinaryStatusFixture) {
			f.changeFacts = func(in *effectreadback.NativeWorkloadSnapshotInput) {
				in.Instances[0].ImageDigest = testWorkloadDigest("f")
			}
		}},
		{"different declared bindings", func(f *ordinaryStatusFixture) {
			f.changeFacts = func(in *effectreadback.NativeWorkloadSnapshotInput) {
				in.Instances[0].Bindings = []statusevidence.Binding{{Kind: "config", ID: "icf-00000000000000001", Version: "2", Slot: "LOG_LEVEL"}}
			}
		}},
		{"superseded while reading snapshot", func(f *ordinaryStatusFixture) {
			f.changeSnapshot = func(_ *effectreadback.WorkloadSnapshot) {
				f.live.Target.Revision = proto.Int64(3)
				f.live.Current.Revision = 3
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			observer := attachOrdinaryStatus(t, f, "test-workloads", "worker", "worker")
			tc.change(observer)
			reports := 0
			f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
				reports++
				row := routedReportComponent(t, request.GetReport(), "worker")
				if row.GetState() != "pending" || len(row.GetReadyInstances()) != 0 || row.GetRoute() != nil {
					t.Fatalf("uncorroborated evidence reached ReportStatus: %v", row)
				}
				return statusReply(t, f, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
			})
			f.restart()
			f.controller.Poll(t.Context(), func(event Event) {
				if !errors.Is(event.Err, errOrdinaryStatusEvidence) && !errors.Is(event.Err, errTargetChanged) {
					t.Errorf("unexpected observation result: %v", event.Err)
				}
			})
			journal, err := f.journal.loadStatus(f.enrollment)
			want := 1
			if tc.name == "superseded while reading snapshot" {
				want = 0
			}
			if err != nil || journal == nil || journal.Pending != nil || reports != want || journal.Sequence != int64(want) {
				t.Fatalf("uncorroborated observation published an unexpected report: reports=%d saved=%+v err=%v", reports, journal, err)
			}
		})
	}
}

func TestOrdinaryAndRoutedStatusUseOneObservedPoint(t *testing.T) {
	for _, workerUnavailable := range []bool{false, true} {
		name := "confirmed at the route point"
		if workerUnavailable {
			name = "unavailable worker leaves the route confirmed"
		}
		t.Run(name, func(t *testing.T) { assertRoutedAndOrdinaryStatus(t, workerUnavailable) })
	}
}

func assertRoutedAndOrdinaryStatus(t *testing.T, workerUnavailable bool) {
	t.Helper()
	f := newRoutedStatusFixture(t, 3, 3, nil)
	f.enrollment.RoutedStatus = &f.profile
	ordinary := attachOrdinaryStatus(t, f.fixture, "routed-evidence", "worker", "worker")
	ordinary.changeWindow = func(w *OrdinaryStatusWindow) { w.NotBefore = f.query.ObservedAt.Add(-time.Millisecond) }
	ordinary.instanceIDs = []string{"ordinary-pod-1"}
	wantWorkerClaims := 1
	if workerUnavailable {
		ordinary.beginErr = errOrdinaryStatusEvidence
		wantWorkerClaims = 0
	}
	calls := 0
	f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		calls++
		report := request.GetReport()
		routed := routedReportComponent(t, report, f.query.ComponentID)
		worker := routedReportComponent(t, report, "worker")
		if !report.GetObservedAt().AsTime().Equal(f.query.ObservedAt) ||
			(!workerUnavailable && !report.GetObservedAt().AsTime().Equal(ordinary.at)) || routed.GetRoute() == nil ||
			worker.GetState() != "pending" || len(worker.GetReadyInstances()) != wantWorkerClaims || worker.GetRoute() != nil {
			t.Fatalf("workload claims were not pinned to a shared point: %v", report)
		}
		return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
	})
	f.restart()
	active, err := f.controller.readTarget(t.Context(), f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	pending := active
	pending.mode = pendingMode
	pending.target = proto.CloneOf(active.target)
	pending.target.Target.Mode = pendingMode
	if err := f.journal.prepareStatusGeneration(t.Context(), f.enrollment, pending); err != nil {
		t.Fatal(err)
	}
	err = f.controller.reportObservations(t.Context(), f.enrollment, active, nil)
	if calls != 1 || (!workerUnavailable && err != nil) || (workerUnavailable && !errors.Is(err, errOrdinaryStatusEvidence)) {
		t.Fatalf("mixed report failed: calls=%d err=%v", calls, err)
	}
}

type ordinaryStatusFixture struct {
	*fixture
	at                      time.Time
	instanceIDs             []string
	query                   OrdinaryStatusQuery
	begins, finishes, reads int
	beginErr                error
	changeWindow            func(*OrdinaryStatusWindow)
	changeReceipt           func(*OrdinaryStatusReceipt)
	changeSnapshot          func(*effectreadback.WorkloadSnapshot)
	changeFacts             func(*effectreadback.NativeWorkloadSnapshotInput)
}

func attachOrdinaryStatus(t *testing.T, f *fixture, targetID, componentID, kind string) *ordinaryStatusFixture {
	t.Helper()
	owner := &f.enrollment.Owners[ownerIndex(f.enrollment, "workloads", targetID)]
	owner.OrdinaryWorkloadComponentID = componentID
	desired := proto.CloneOf(f.live.GetCurrent().GetSpec())
	if desired == nil {
		desired = &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	}
	component := &ioriv1.ComponentSpec{ComponentId: componentID, Kind: kind,
		Image: "registry.example/ordinary@" + testWorkloadDigest("d"), Replicas: proto.Int32(2)}
	if kind == "web" {
		component.ContainerPort = proto.Int32(8080)
		component.ReadinessProbe = &ioriv1.Probe{Path: "/ready", Port: 8080}
	}
	desired.Components = append(desired.Components, component)
	(&ordinaryWorkloadFixture{t: t, target: f.live}).setDeclaration(desired)
	observer := &ordinaryStatusFixture{fixture: f, instanceIDs: []string{"ordinary-pod-1", "ordinary-pod-2"}}
	f.enrollment.OrdinaryStatus = append(f.enrollment.OrdinaryStatus, OrdinaryStatusProfile{
		ComponentID: componentID, EvidenceTargetID: targetID, ClusterID: "test-cluster",
		NamespaceUID: "test-namespace", DeploymentUID: "test-deployment", Observer: observer, Readback: observer,
	})
	return observer
}

func (f *ordinaryStatusFixture) BeginOrdinary(_ context.Context, query OrdinaryStatusQuery) (OrdinaryStatusWindow, error) {
	f.begins++
	f.query = query
	now := time.Now().UTC()
	window := OrdinaryStatusWindow{OrdinaryStatusQuery: query, ID: "ordinary-window",
		NotBefore: now.Truncate(time.Millisecond).Add(time.Millisecond), ExpiresAt: now.Add(5 * time.Second)}
	if f.changeWindow != nil {
		f.changeWindow(&window)
	}
	return window, f.beginErr
}

func (f *ordinaryStatusFixture) FinishOrdinary(_ context.Context, query OrdinaryStatusQuery, id string, at time.Time) (OrdinaryStatusReceipt, error) {
	f.finishes++
	if query != f.query || id != "ordinary-window" {
		return OrdinaryStatusReceipt{}, errOrdinaryStatusEvidence
	}
	f.at = at
	receipt := OrdinaryStatusReceipt{OrdinaryStatusQuery: query, SnapshotID: "ordinary-snapshot", ObservedAt: at,
		InstanceIDs: slices.Clone(f.instanceIDs)}
	if f.changeReceipt != nil {
		f.changeReceipt(&receipt)
	}
	return receipt, nil
}

func (f *ordinaryStatusFixture) ReadWorkloadSnapshot(_ context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	f.reads++
	if query.Scope != f.query.Scope || query.InstallationID != f.query.InstallationID || query.ComponentID != f.query.ComponentID ||
		query.TargetID != f.query.TargetID || !slices.Equal(query.InstanceIDs, f.instanceIDs) || !query.ObservedAt.Equal(f.at) {
		return nil, errOrdinaryStatusEvidence
	}
	fingerprint := ""
	for _, entry := range f.live.Current.ComponentFingerprints {
		if entry.GetComponentId() == query.ComponentID {
			fingerprint = entry.GetFingerprint()
		}
	}
	input := effectreadback.NativeWorkloadSnapshotInput{WorkloadSelection: query.WorkloadSelection, SnapshotID: "ordinary-snapshot",
		ClusterID: "test-cluster", NamespaceUID: "test-namespace", ResourceVersion: "list-ordinary", MeasuredAt: f.at,
		ValidFrom: f.at, ValidThrough: f.at}
	for _, id := range query.InstanceIDs {
		input.Instances = append(input.Instances, effectreadback.NativeWorkloadInstance{
			PodResourceVersion: "pod-1", NodeUID: "test-node", ContainerID: "containerd://" + id, RuntimeStateVersion: "runtime-1",
			Instance: statusevidence.Instance{InstanceID: id, WorkloadUID: "test-deployment",
				Generation: query.Scope.AssignmentGeneration, Revision: query.Scope.SpecRevision,
				Ready: true, RuntimeImageVerified: true, ProfileID: "native-profile", LaunchPlanDigest: testWorkloadDigest("b"),
				ImageDigest: testWorkloadDigest("d"), RuntimeImageDigest: testWorkloadDigest("e"), AppliedFingerprint: fingerprint,
				Backend: statusevidence.Backend{ClusterID: input.ClusterID, NamespaceUID: input.NamespaceUID, PodUID: id}},
		})
	}
	if f.changeFacts != nil {
		f.changeFacts(&input)
	}
	snapshot, err := effectreadback.NewNativeWorkloadSnapshot(input)
	if f.changeSnapshot != nil {
		f.changeSnapshot(&snapshot)
	}
	return &snapshot, err
}

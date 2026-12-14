// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestWorkerAndJobEvidenceForProductionSpec(t *testing.T) {
	const (
		workerID        = "events"
		jobID           = "migrate"
		runKey          = "migration-1"
		nextRunKey      = "migration-2"
		evidenceRef     = "migration-result"
		configID        = "icf-00000000000000001"
		sourceRevision  = int64(2)
		currentRevision = int64(3)
		generation      = int64(2)
	)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	completedAt := now.Add(-10 * time.Minute)
	workerDigest := "sha256:" + strings.Repeat("a", 64)
	jobDigest := "sha256:" + strings.Repeat("b", 64)
	declared := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: workerID, Kind: "worker", Image: "registry.example/events@" + workerDigest,
			ReadinessProbe: &ioriv1.Probe{Port: 9000, Path: "/healthz"},
			Bindings: []*ioriv1.EnvBinding{{Kind: "config", EnvName: "QUEUE_NAME", Key: "queue",
				Ref: &ioriv1.ExternalRef{Id: configID, Version: "7"}}}},
		{ComponentId: jobID, Kind: "job", Image: "registry.example/migrate@" + jobDigest,
			RunKey: proto.String(runKey), Args: &ioriv1.StringValues{Values: []string{"up"}},
			Bindings: []*ioriv1.EnvBinding{{Kind: "config", EnvName: "MIGRATION_MODE", Key: "mode",
				Ref: &ioriv1.ExternalRef{Id: configID, Version: "7"}}}},
	}}
	source := productionEvidenceSnapshot(t, declared, sourceRevision, completedAt.Add(-time.Minute))
	declared.Components[0].Bindings[0].Ref.Version = "8"
	current := productionEvidenceSnapshot(t, declared, currentRevision, now.Add(-time.Minute))
	declared.Components[1].RunKey = proto.String(nextRunKey)
	next := productionEvidenceSnapshot(t, declared, currentRevision, now.Add(-time.Minute))
	workerFingerprint := current.GetComponentFingerprints()[0].GetFingerprint()
	sourceJobFingerprint := source.GetComponentFingerprints()[1].GetFingerprint()
	config := Binding{Kind: "config", ID: configID, Version: "8", Slot: "QUEUE_NAME"}
	oldConfig := Binding{Kind: "config", ID: configID, Version: "7", Slot: "QUEUE_NAME"}
	jobConfig := Binding{Kind: "config", ID: configID, Version: "7", Slot: "MIGRATION_MODE"}
	wrongJobConfig := jobConfig
	wrongJobConfig.Version = "8"
	workloads := store.FenceTarget{Kind: "workloads", TargetID: "worker-owner"}
	jobs := store.FenceTarget{Kind: "jobs", TargetID: "job-owner"}
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env"}

	tests := []struct {
		name        string
		state       string
		bindings    []Binding
		jobBindings []Binding
		previous    bool
		invalid     bool
	}{
		{name: "both components proven with the original Job completion", state: "succeeded", bindings: []Binding{config}, jobBindings: []Binding{jobConfig}},
		{name: "worker binding missing", state: "succeeded", jobBindings: []Binding{jobConfig}, invalid: true},
		{name: "worker bound to the previous version", state: "succeeded", bindings: []Binding{oldConfig}, jobBindings: []Binding{jobConfig}, invalid: true},
		{name: "successful Job missing binding evidence", state: "succeeded", bindings: []Binding{config}, invalid: true},
		{name: "successful Job bound to the wrong version", state: "succeeded", bindings: []Binding{config}, jobBindings: []Binding{wrongJobConfig}, invalid: true},
		{name: "unknown Job outcome stays terminal without a Job lookup", state: "unknown", bindings: []Binding{config}},
		{name: "previous success does not satisfy a new Job key", state: "running", bindings: []Binding{config}, jobBindings: []Binding{jobConfig}, previous: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := current
			inputRunKey := runKey
			if tc.previous {
				snapshot = next
				inputRunKey = nextRunKey
			}
			var lookups []int64
			query := Query{
				Address: address, Spec: snapshot, DesiredRevision: currentRevision, Now: now,
				ProtectedTargets: []store.FenceTarget{workloads, jobs},
				LoadSpec: func(_ context.Context, revision int64) (*ioriv1.SpecSnapshot, error) {
					lookups = append(lookups, revision)
					return source, nil
				},
			}
			job := &ioriv1.ComponentObservation{ComponentId: jobID, Kind: "job", State: tc.state,
				RunKey: proto.String(inputRunKey), RunDefinitionDigest: proto.String(snapshot.GetComponentFingerprints()[1].GetFingerprint())}
			if tc.state == "succeeded" {
				job.CompletedAt = timestamppb.New(completedAt)
				job.ImageDigest = proto.String(jobDigest)
				job.RuntimeImageDigest = proto.String(jobDigest)
				job.ExecutionEvidenceRef = proto.String(evidenceRef)
			}
			if tc.previous {
				job.PreviousResult = &ioriv1.PreviousJobResult{
					SourceRevision: sourceRevision, RunKey: runKey, RunDefinitionDigest: sourceJobFingerprint,
					State: "succeeded", CompletedAt: timestamppb.New(completedAt),
					ImageDigest: jobDigest, RuntimeImageDigest: jobDigest, ExecutionEvidenceRef: evidenceRef,
				}
			}
			report := &ioriv1.StatusReport{
				AssignmentGeneration: generation, SpecRevision: currentRevision, Sequence: 1, ObservedAt: timestamppb.New(now),
				Components: []*ioriv1.ComponentObservation{
					{ComponentId: workerID, Kind: "worker", State: "ready", ReadyInstances: []*ioriv1.InstanceEvidence{{
						InstanceId: "worker-pod", Revision: currentRevision, ImageDigest: workerDigest,
						RuntimeImageDigest: workerDigest, AppliedFingerprint: workerFingerprint,
					}}},
					job,
				},
			}
			wantJobLookup := tc.state == "succeeded" || tc.previous
			authority := statusAuthorityFunc(func(_ context.Context, request ReadRequest) (ReadResult, error) {
				if request.Scope != (Scope{Address: address, SpecRevision: currentRevision, AssignmentGeneration: generation}) ||
					len(request.Items) == 0 || len(request.Items) > 2 || (len(request.Items) == 2) != wantJobLookup {
					t.Fatalf("unexpected owner request: %+v", request)
				}
				worker := request.Items[0]
				if worker.Kind != KindInstances || worker.ComponentID != workerID || !worker.ObservedAt.Equal(now) ||
					!slices.Equal(worker.InstanceIDs, []string{"worker-pod"}) {
					t.Fatalf("unexpected worker selector: %+v", worker)
				}
				reply := ReadResult{Scope: request.Scope, Items: []ReadEvidence{{
					ID: worker.ID, Kind: KindInstances, Result: Confirmed, Target: workloads, SnapshotID: "worker-snapshot",
					MeasuredAt: now, ReadAt: now, ValidFrom: now.Add(-time.Second), ValidThrough: now,
					Instances: []Instance{{InstanceID: "worker-pod", Ready: true, Generation: generation, Revision: currentRevision,
						ImageDigest: workerDigest, RuntimeImageDigest: workerDigest, AppliedFingerprint: workerFingerprint,
						Backend: Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: "worker-pod"}, Bindings: tc.bindings}},
				}}}
				if wantJobLookup {
					item := request.Items[1]
					if item.Kind != KindJob || item.ComponentID != jobID || item.RunKey != runKey ||
						item.RunDefinitionDigest != sourceJobFingerprint || item.ExecutionEvidenceRef != evidenceRef {
						t.Fatalf("unexpected Job selector: %+v", item)
					}
					reply.Items = append(reply.Items, ReadEvidence{
						ID: item.ID, Kind: KindJob, Result: Confirmed, Target: jobs, SnapshotID: "job-snapshot",
						MeasuredAt: completedAt, ReadAt: now,
						Job: &Job{ComponentID: jobID, RunKey: runKey, RunDefinitionDigest: sourceJobFingerprint,
							ExecutionEvidenceRef: evidenceRef, SourceRevision: sourceRevision, SourceGeneration: 1,
							State: "succeeded", ImageDigest: jobDigest, RuntimeImageDigest: jobDigest,
							JobUID: "migration-job", CompletedAt: completedAt, Bindings: tc.jobBindings},
					})
				}
				return reply, nil
			})
			readbackCalls := 0
			checked := checkedStatusAuthority{statusAuthorityFunc: authority, verify: func(current CurrentWorkload) error {
				if current.ComponentID != workerID || current.RouteID != "" || current.RouteVersion != "" ||
					current.Point.Target != workloads {
					t.Fatalf("unexpected current workload check: %+v", current)
				}
				readbackCalls++
				return nil
			}}
			result, err := Evaluate(t.Context(), checked, query, report)
			if tc.invalid {
				if result.Complete || evidenceReason(err) != "EVIDENCE_INVALID" {
					t.Fatalf("unproven binding did not invalidate the report: %+v (%v)", result, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if readbackCalls != 1 {
				t.Fatalf("current workload checks = %d, want one worker check", readbackCalls)
			}
			wantReady := []string{workerID}
			complete := tc.state == "succeeded"
			if complete {
				wantReady = append(wantReady, jobID)
			}
			if result.Complete != complete || result.Terminal != (tc.state == "unknown") ||
				!slices.Equal(result.Observation.GetReadyComponents(), wantReady) {
				t.Fatalf("unexpected readiness: %+v", result)
			}
			if wantJobLookup && !slices.Equal(lookups, []int64{sourceRevision}) || !wantJobLookup && len(lookups) != 0 {
				t.Fatalf("unexpected Job source revisions read: %v", lookups)
			}
			component := result.Observation.GetComponents()[1]
			if complete && !proto.Equal(component.GetJobCompletedAt(), timestamppb.New(completedAt)) ||
				!complete && component.GetJobCompletedAt() != nil || tc.previous && component.GetPreviousJobRunKey() != runKey {
				t.Fatalf("unexpected Job projection: %v", component)
			}
			if tc.state == "unknown" && (len(result.Diagnostics) != 1 || result.Diagnostics[0].GetCode() != "JOB_OUTCOME_UNKNOWN") {
				t.Fatalf("unexpected unknown Job diagnostics: %v", result.Diagnostics)
			}
		})
	}
}

func productionEvidenceSnapshot(t *testing.T, input *ioriv1.ApplicationSpec, revision int64, at time.Time) *ioriv1.SpecSnapshot {
	t.Helper()
	normalized, err := spec.NormalizeV1(input, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &ioriv1.SpecSnapshot{Revision: revision, Spec: normalized.Spec, CreatedAt: timestamppb.New(at)}
	for _, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		snapshot.ComponentFingerprints = append(snapshot.ComponentFingerprints,
			&ioriv1.ComponentFingerprint{ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id]})
	}
	return snapshot
}

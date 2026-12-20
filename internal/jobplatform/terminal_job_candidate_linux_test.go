// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestTerminalJobCandidateJoinsWALAdmissionWithProtectedExecution(t *testing.T) {
	f := terminalCandidateFixture(t)
	reader, err := NewTerminalJobCandidateReader(f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := reader.Observe(t.Context(), f.gate, f.ticket, f.physical, false, f.job)
	if err != nil {
		t.Fatal(err)
	}
	pod := f.inventory.Lineage.Birth.Pod
	if candidate.Cut.Job != f.cut.Job || len(candidate.Cut.Candidates) != 1 || candidate.Pod.UID != pod.UID ||
		candidate.Pod.ResourceVersion != pod.ResourceVersion || candidate.RuntimeImageDigest != f.inventory.Lineage.Launch.ManifestDigest ||
		candidate.State != jobledger.Succeeded || !candidate.CompletedAt.Equal(*f.job.CompletionTime) ||
		candidate.Prepare.Receipt != f.prepared.Receipt || candidate.Prepare.Stop == nil ||
		candidate.Bindings == nil || f.calls != "check,cut,inventory,prepare,inventory," {
		t.Fatalf("terminal candidate did not preserve the exact scoped evidence: %+v", candidate)
	}
}

func TestTerminalJobCandidateDeniesIncompleteAndConflictingProof(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*candidateFixture)
		closed  bool
		prepare bool
		want    error
	}{
		{"unrelated Job observation", func(f *candidateFixture) { f.job.UID = kubeobserve.UID(uuid.NewString()) }, false, false, jobledger.ErrDenied},
		{"running Job", func(f *candidateFixture) { f.job.Conditions = nil }, false, false, jobledger.ErrOutcomePending},
		{"terminal metadata without inventory", func(f *candidateFixture) { f.inventory.Lineage = nil }, true, false, jobledger.ErrUnavailable},
		{"no confirmed admission cut", func(f *candidateFixture) { f.cutErr = jobledger.ErrUnavailable }, true, false, jobledger.ErrUnavailable},
		{"second preregistration not retained", func(f *candidateFixture) { f.cut.Candidates = append(f.cut.Candidates, f.cut.Candidates[0]) },
			true, false, jobledger.ErrUnavailable},
		{"different admitted Pod UID", func(f *candidateFixture) { f.cut.Candidates[0].PodUID = uuid.NewString() }, true, false, jobledger.ErrUnavailable},
		{"different final Pod shape", func(f *candidateFixture) { f.cut.Candidates[0].ShapeDigest = candidateDigest("9") }, true, false, jobledger.ErrUnavailable},
		{"retired creator's UID", func(f *candidateFixture) { f.cut.Candidates[0].CreatorUID = uuid.NewString() }, true, false, jobledger.ErrUnavailable},
		{"unsealed Pod set", func(f *candidateFixture) { f.cut.ClosedAt = time.Time{} }, true, false, jobledger.ErrUnavailable},
		{"runtime and Prepare unavailable", func(f *candidateFixture) { f.prepareErr = jobledger.ErrUnavailable }, true, true, jobledger.ErrUnavailable},
		{"unconfirmed Prepare receipt", func(f *candidateFixture) { f.prepared.Receipt = jobissuance.Receipt{} }, true, true, jobledger.ErrUnavailable},
		{"different runtime exit", func(f *candidateFixture) { f.prepared.Runtime.ExitCode = 2 }, true, true, jobledger.ErrUnavailable},
		{"missing Stop sample", func(f *candidateFixture) { f.prepared.Stop = nil }, true, true, jobledger.ErrUnavailable},
		{"different stopped sandbox", func(f *candidateFixture) { f.prepared.Stop.Key.SandboxID = strings.Repeat("c", 64) }, true, true, jobledger.ErrUnavailable},
		{"missing fence CREATE corroboration", func(f *candidateFixture) { f.fenceClaimed = true; f.inventory.FenceClaimed = true },
			true, false, jobledger.ErrUnavailable},
		{"Pod changes across runtime proof", func(f *candidateFixture) { f.changeAfterPrepare = true }, true, true, jobledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := terminalCandidateFixture(t)
			tc.change(f)
			reader, err := NewTerminalJobCandidateReader(f, f, f)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := reader.Observe(t.Context(), f.gate, f.ticket, f.physical, f.fenceClaimed, f.job)
			if candidate != nil || !errors.Is(err, tc.want) || strings.Contains(f.calls, "cut,") != tc.closed ||
				strings.Contains(f.calls, "prepare,") != tc.prepare {
				t.Fatalf("unproven candidate=%+v, err=%v, calls=%s", candidate, err, f.calls)
			}
		})
	}
}

type candidateFixture struct {
	t                  *testing.T
	gate               jobledger.Gate
	ticket             jobledger.Ticket
	physical           jobledger.Physical
	job                kubeobserve.JobObservation
	inventory          TerminalJobPodInventory
	cut                jobledger.PodAdmissionCut
	prepared           TerminalJobPrepareConfirmation
	cutErr, prepareErr error
	fenceClaimed       bool
	changeAfterPrepare bool
	calls              string
}

func terminalCandidateFixture(t *testing.T) *candidateFixture {
	t.Helper()
	_, ticket := testQuery(t)
	ticket.Scope.InstallationID, ticket.Scope.OwnerID, ticket.Scope.TargetID = "iori-mvp", "native-jobs", "native-jobs"
	ticket.Key.InstallationID = ticket.Scope.InstallationID
	_, targetsDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	ticket.Pair.Generation, ticket.Pair.TargetsDigest = 1, targetsDigest
	ticket.Slot.Name, ticket.Slot.NamespaceUID, ticket.Slot.ClusterID = jobledger.JobName(ticket.Key), uuid.NewString(), "iori-kind"
	key := kubeobserve.ManifestBirthKey{NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), PodUID: kubeobserve.UID(uuid.NewString()),
		Scope:         kubeobserve.ManifestBirthScope{InstallationID: ticket.Scope.InstallationID, ClusterID: ticket.Slot.ClusterID},
		ContainerName: "app", ContainerID: strings.Repeat("a", 64), SandboxID: strings.Repeat("b", 64)}
	f := &candidateFixture{t: t, ticket: ticket}
	f.gate = jobledger.Gate{Scope: ticket.Scope, ControllerID: ticket.ControllerID, Pair: ticket.Pair, Open: true}
	f.physical = jobledger.Physical{UID: uuid.NewString(), Kind: jobledger.PhysicalRun}
	preregistered := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	completed := preregistered.Add(10 * time.Second)
	suspended := false
	f.job = kubeobserve.JobObservation{Name: ticket.Slot.Name, UID: kubeobserve.UID(f.physical.UID), Namespace: ticket.Slot.Namespace,
		NamespaceUID: key.NamespaceUID, ResourceVersion: "120", CompletionTime: &completed, Succeeded: 1, Suspend: &suspended,
		Conditions: []kubeobserve.JobCondition{{Type: "Complete", Status: "True", LastTransitionTime: &completed}}}
	containerID, exit := "containerd://"+key.ContainerID, int32(0)
	pod := kubeobserve.Pod{Name: "native-job-pod", UID: key.PodUID, Namespace: ticket.Slot.Namespace, ResourceVersion: "119",
		ServiceAccountName: ticket.Scope.Address.ApplicationID, Phase: kubeobserve.PodSucceeded,
		ContainerStatuses: []kubeobserve.ContainerStatus{{Name: "app", ContainerID: containerID, State: kubeobserve.ContainerTerminated,
			Termination: &kubeobserve.ContainerTermination{ContainerID: containerID, ExitCode: &exit}}},
	}
	templateDigest, creatorUID := candidateDigest("a"), uuid.NewString()
	profile := &effectreadback.WorkloadPlan{Scope: statusevidence.Scope{Address: ticket.Scope.Address,
		AssignmentGeneration: ticket.Pair.Generation, SpecRevision: ticket.Pair.Revision, ProtectedTargetsDigest: ticket.Pair.TargetsDigest},
		ComponentID: ticket.Key.ComponentID, ClusterID: ticket.Slot.ClusterID, NamespaceUID: ticket.Slot.NamespaceUID,
		ServiceAccountUID: uuid.NewString(), ProfileDigest: candidateDigest("b"), DirectDelivery: &effectreadback.DirectDeliveryPlan{FederationTokenAudience: "vault"}}
	lineage := &TerminalJobLineage{Ticket: ticket, Job: f.job, CreatorUID: creatorUID, Profile: profile,
		Launch: &deploymentrender.ApprovedJobLaunch{ChangeDigest: ticket.ChangeDigest, ManifestDigest: candidateDigest("c"),
			Plan: jobledger.Plan{ImageDigest: ticket.ImageDigest}},
		Birth: kubeobserve.AdmittedPodProvenance{
			PodProvenance: kubeobserve.PodProvenance{Pod: pod, NamespaceUID: key.NamespaceUID, ServiceAccountUID: kubeobserve.UID(profile.ServiceAccountUID),
				Controller: kubeobserve.OwnerReference{Name: f.job.Name, UID: f.job.UID, Kind: "Job", APIVersion: "batch/v1", Controller: true}, TemplateDigest: templateDigest}},
	}
	f.inventory = TerminalJobPodInventory{OpeningPodListVersion: "121", ClosingPodListVersion: "122", Lineage: lineage}
	f.cut = jobledger.PodAdmissionCut{Job: jobledger.PodAdmissionJob{Ticket: ticket, JobUID: f.physical.UID, ActivationID: uuid.NewString(),
		ProfileDigest: candidateDigest("d")}, PreregisteredAt: preregistered, ClosedAt: completed.Add(time.Second),
		Candidates: []jobledger.PodAttemptCandidate{{PodUID: string(pod.UID), PodName: pod.Name, AdmissionUID: uuid.NewString(),
			ShapeDigest: templateDigest, CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: creatorUID}}}
	registration := f.cut.Candidates[0]
	lineage.NativeAdmission = &registration
	f.prepared = TerminalJobPrepareConfirmation{
		Runtime: kubeobserve.TerminalJobRuntimeObservation{Key: key, PodResourceVersion: pod.ResourceVersion,
			SandboxCreatedAt: preregistered.Add(2 * time.Second), ContainerCreatedAt: preregistered.Add(3 * time.Second),
			StartedAt: preregistered.Add(5 * time.Second), FinishedAt: preregistered.Add(6 * time.Second)},
		Receipt: jobissuance.Receipt{Digest: candidateDigest("e"), RecordedAt: preregistered.Add(4 * time.Second)},
	}
	f.prepared.Stop = &kubeobserve.JobPodCgroupStopSample{
		Key:              kubeobserve.JobPodCgroupKey{Scope: key.Scope, NamespaceUID: key.NamespaceUID, JobUID: f.job.UID, PodUID: pod.UID, SandboxID: key.SandboxID},
		SandboxCreatedAt: f.prepared.Runtime.SandboxCreatedAt, SampledAt: preregistered.Add(8 * time.Second)}
	return f
}

func (f *candidateFixture) CloseNativePodAdmission(_ context.Context, gate jobledger.Gate, ticket jobledger.Ticket, jobUID string) (jobledger.PodAdmissionCut, error) {
	f.t.Helper()
	f.calls += "cut,"
	if gate != f.gate || ticket != f.ticket || jobUID != f.physical.UID {
		f.t.Fatal("closing a different Job admission")
	}
	return f.cut, f.cutErr
}

func (f *candidateFixture) CheckNativeTerminalJob(_ context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation,
) error {
	f.t.Helper()
	f.calls += "check,"
	if ticket != f.ticket || physical != f.physical || !sameTerminalJob(observation, f.job) {
		f.t.Fatal("checking a different native Job before sealing admission")
	}
	return nil
}

func (f *candidateFixture) ObserveNativeInventory(_ context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation, cut jobledger.PodAdmissionCut,
) (*TerminalJobPodInventory, error) {
	f.t.Helper()
	f.calls += "inventory,"
	if ticket != f.ticket || physical != f.physical || !sameTerminalJob(observation, f.job) || cut.Job != f.cut.Job {
		f.t.Fatal("observing a different native Job")
	}
	if f.changeAfterPrepare && strings.Contains(f.calls, "prepare,") {
		replacement := f.inventory
		lineage := *f.inventory.Lineage
		lineage.Birth.Pod.ResourceVersion = "124"
		replacement.Lineage = &lineage
		return &replacement, nil
	}
	return &f.inventory, nil
}

func (f *candidateFixture) Confirm(_ context.Context, lineage *TerminalJobLineage) (TerminalJobPrepareConfirmation, error) {
	f.t.Helper()
	f.calls += "prepare,"
	if lineage != f.inventory.Lineage {
		f.t.Fatal("Prepare queried for another lineage")
	}
	return f.prepared, f.prepareErr
}

func candidateDigest(fill string) string { return "sha256:" + strings.Repeat(fill, 64) }

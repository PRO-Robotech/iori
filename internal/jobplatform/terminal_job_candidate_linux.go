// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type nativeJobPodAdmission interface {
	CloseNativePodAdmission(context.Context, jobledger.Gate, jobledger.Ticket, string) (jobledger.PodAdmissionCut, error)
}

type terminalJobInventoryReader interface {
	CheckNativeTerminalJob(context.Context, jobledger.Ticket, jobledger.Physical, kubeobserve.JobObservation) error
	ObserveNativeInventory(context.Context, jobledger.Ticket, jobledger.Physical, kubeobserve.JobObservation, jobledger.PodAdmissionCut) (*TerminalJobPodInventory, error)
}

type terminalJobPrepareReader interface {
	Confirm(context.Context, *TerminalJobLineage) (TerminalJobPrepareConfirmation, error)
}

// TerminalJobCandidateReader joins the closed Kubernetes admission set,
// persisted Pod lineage, runtime exit, and the exact WAL-confirmed Prepare receipt
// for an installed Job. The caller supplies independent settlement authorization.
type TerminalJobCandidateReader struct {
	admission nativeJobPodAdmission
	inventory terminalJobInventoryReader
	prepare   terminalJobPrepareReader
}

// TerminalJobCandidate identifies a corroborated container outcome. A Stop
// sample covers the selected sandbox. A terminal outcome also requires proof
// that the Job's runtime scope is drained and closed to further execution.
type TerminalJobCandidate struct {
	Cut                jobledger.PodAdmissionCut
	Pod                TerminalJobPodIdentity
	State              jobledger.State
	CompletedAt        time.Time
	RuntimeImageDigest string
	Bindings           []jobledger.OutcomeBinding
	Prepare            TerminalJobPrepareConfirmation
	FenceDispatch      *kubeobserve.JobFenceCreateAuditEvidence
}

func NewTerminalJobCandidateReader(admission nativeJobPodAdmission, inventory terminalJobInventoryReader,
	prepare terminalJobPrepareReader,
) (*TerminalJobCandidateReader, error) {
	if admission == nil || inventory == nil || prepare == nil {
		return nil, jobledger.ErrInvalid
	}
	return &TerminalJobCandidateReader{admission: admission, inventory: inventory, prepare: prepare}, nil
}

func (r *TerminalJobCandidateReader) Observe(ctx context.Context, gate jobledger.Gate, ticket jobledger.Ticket,
	physical jobledger.Physical, fenceClaimed bool, observation kubeobserve.JobObservation,
) (*TerminalJobCandidate, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	if !validTicket(ticket) || !nativeTerminalTarget(gate.Scope, ticket) || physical.Kind != jobledger.PhysicalRun ||
		!jwsv1.ValidJTI(physical.UID) || observation.UID != kubeobserve.UID(physical.UID) ||
		observation.Name != ticket.Slot.Name || observation.Namespace != ticket.Slot.Namespace ||
		observation.NamespaceUID != kubeobserve.UID(ticket.Slot.NamespaceUID) {
		return nil, jobledger.ErrDenied
	}
	state, completedAt, err := jobledger.NativeOutcome(observation)
	if err != nil {
		return nil, err
	}
	if err := r.inventory.CheckNativeTerminalJob(ctx, ticket, physical, observation); err != nil {
		return nil, err
	}
	cut, err := r.admission.CloseNativePodAdmission(ctx, gate, ticket, physical.UID)
	if err != nil {
		return nil, err
	}
	if !nativeTerminalCut(cut, ticket, physical) {
		return nil, jobledger.ErrUnavailable
	}
	opening, err := r.inventory.ObserveNativeInventory(ctx, ticket, physical, observation, cut)
	if err != nil || !matchesCandidateInventory(opening, ticket, physical, fenceClaimed, observation) ||
		!matchesCandidateCut(cut, opening.Lineage) {
		return nil, jobledger.ErrUnavailable
	}
	lineage := opening.Lineage
	prepared, err := r.prepare.Confirm(ctx, lineage)
	if err != nil || !matchesCandidateRuntime(lineage, prepared, state, completedAt) {
		return nil, jobledger.ErrUnavailable
	}

	closing, err := r.inventory.ObserveNativeInventory(ctx, ticket, physical, observation, cut)
	if err != nil || !matchesCandidateInventory(closing, ticket, physical, fenceClaimed, observation) ||
		!matchesCandidateCut(cut, closing.Lineage) ||
		!sameCandidateLineage(opening, closing) || ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	pod := lineage.Birth.Pod
	bindings := make([]jobledger.OutcomeBinding, 0, len(lineage.Profile.Bindings))
	for _, binding := range lineage.Profile.Bindings {
		bindings = append(bindings, jobledger.OutcomeBinding(binding))
	}
	return &TerminalJobCandidate{
		Cut: cut, Pod: TerminalJobPodIdentity{Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion},
		State: state, CompletedAt: completedAt, RuntimeImageDigest: lineage.Launch.ManifestDigest, Bindings: bindings,
		Prepare: prepared, FenceDispatch: closing.FenceDispatch,
	}, nil
}

func nativeTerminalTarget(scope jobledger.Scope, ticket jobledger.Ticket) bool {
	return scope == ticket.Scope && scope.InstallationID == "iori-mvp" && scope.OwnerID == "native-jobs" &&
		scope.TargetID == "native-jobs" && ticket.Slot.ClusterID == "iori-kind" && ticket.Slot.Name == jobledger.JobName(ticket.Key)
}

func matchesCandidateInventory(inventory *TerminalJobPodInventory, ticket jobledger.Ticket, physical jobledger.Physical,
	fenceClaimed bool, observation kubeobserve.JobObservation,
) bool {
	if inventory == nil || inventory.Lineage == nil || inventory.Lineage.Launch == nil || inventory.Lineage.Profile == nil ||
		inventory.FenceClaimed != fenceClaimed || inventory.OpeningPodListVersion == "" || inventory.ClosingPodListVersion == "" {
		return false
	}
	lineage := inventory.Lineage
	pod := lineage.Birth.Pod
	job := lineage.Job
	phase := singleTerminalJobPodPhase(job)
	if lineage.Ticket != ticket || job.Name != observation.Name || job.UID != observation.UID ||
		job.Namespace != observation.Namespace || job.NamespaceUID != observation.NamespaceUID ||
		!sameTerminalJob(job, observation) || !jwsv1.ValidJTI(string(pod.UID)) || pod.UID == job.UID ||
		phase == "" || pod.Phase != phase || pod.DeletionTimestamp != nil ||
		pod.Namespace != job.Namespace || pod.ResourceVersion == "" || lineage.Birth.NamespaceUID != job.NamespaceUID ||
		lineage.Birth.Controller != (kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID, Controller: true}) ||
		lineage.Birth.AuditID != "" || lineage.NativeAdmission == nil || lineage.Launch.ChangeDigest != ticket.ChangeDigest ||
		lineage.Launch.Plan.ImageDigest != ticket.ImageDigest || !sha256Pattern.MatchString(lineage.Launch.ManifestDigest) {
		return false
	}
	if !fenceClaimed {
		return inventory.FenceDispatch == nil
	}
	fence := inventory.FenceDispatch
	return fence != nil && jwsv1.ValidJTI(fence.AuditID) && fence.Retained.Kind == kubeobserve.JobKindRun &&
		string(fence.Retained.UID) == physical.UID &&
		(fence.Result == kubeobserve.JobFenceCreateCollision || fence.Result == kubeobserve.JobFenceCreateDeniedRetainedRun)
}

func matchesCandidateCut(cut jobledger.PodAdmissionCut, lineage *TerminalJobLineage) bool {
	candidate, birth := cut.Candidates[0], lineage.Birth
	return *lineage.NativeAdmission == candidate && candidate.PodUID == string(birth.Pod.UID) && candidate.PodName == birth.Pod.Name &&
		candidate.ShapeDigest == birth.TemplateDigest && sha256Pattern.MatchString(candidate.ShapeDigest) &&
		jwsv1.ValidJTI(candidate.AdmissionUID) && candidate.CreatorName == kubeobserve.NativeJobPodCreator &&
		jwsv1.ValidJTI(candidate.CreatorUID) && candidate.CreatorUID == lineage.CreatorUID
}

func matchesCandidateRuntime(lineage *TerminalJobLineage, proof TerminalJobPrepareConfirmation, state jobledger.State, completedAt time.Time) bool {
	native, stop := proof.Runtime, proof.Stop
	return matchesTerminalJobContainer(lineage, native) && (native.ExitCode == 0) == (state == jobledger.Succeeded) &&
		!native.StartedAt.IsZero() && !native.FinishedAt.IsZero() && !completedAt.Before(native.FinishedAt.Truncate(time.Second)) &&
		sha256Pattern.MatchString(proof.Receipt.Digest) && !proof.Receipt.RecordedAt.IsZero() && !proof.Receipt.RecordedAt.After(native.StartedAt) &&
		stop != nil && stop.Key == (kubeobserve.JobPodCgroupKey{Scope: native.Key.Scope, NamespaceUID: native.Key.NamespaceUID,
		JobUID: lineage.Job.UID, PodUID: native.Key.PodUID, SandboxID: native.Key.SandboxID}) &&
		!native.SandboxCreatedAt.IsZero() && stop.SandboxCreatedAt.Equal(native.SandboxCreatedAt) &&
		stop.SandboxAttempt == native.SandboxAttempt && !stop.SampledAt.Before(native.StartedAt) && !stop.SampledAt.Before(native.FinishedAt)
}

func sameCandidateLineage(a, b *TerminalJobPodInventory) bool {
	first, current := a.Lineage, b.Lineage
	firstPod, currentPod := first.Birth.Pod, current.Birth.Pod
	fencesMatch := a.FenceDispatch == nil && b.FenceDispatch == nil
	if a.FenceDispatch != nil && b.FenceDispatch != nil {
		fencesMatch = *a.FenceDispatch == *b.FenceDispatch
	}
	return fencesMatch && firstPod.UID == currentPod.UID && firstPod.Name == currentPod.Name &&
		firstPod.ResourceVersion == currentPod.ResourceVersion && *first.NativeAdmission == *current.NativeAdmission &&
		first.Birth.TemplateDigest == current.Birth.TemplateDigest && first.Profile.ProfileDigest == current.Profile.ProfileDigest &&
		first.Launch.ManifestDigest == current.Launch.ManifestDigest
}

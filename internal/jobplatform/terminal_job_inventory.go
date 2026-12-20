// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// TerminalJobPodInventory gives the versions of the two current Kubernetes Pod
// snapshots that agreed on one retained terminal Pod. Lineage binds that Pod
// version to the enrolled Job UID and original sealed approval. Evidence of Pods
// removed before or between snapshots, applied bindings, and process drain must
// come from independent sources.
type TerminalJobPodInventory struct {
	OpeningPodListVersion kubeobserve.ResourceVersion
	ClosingPodListVersion kubeobserve.ResourceVersion
	FenceClaimed          bool
	FenceDispatch         *kubeobserve.JobFenceCreateAuditEvidence
	Lineage               *TerminalJobLineage
}

// ObserveInventory is called after settlement authorization. The exact Job and
// its WAL enrollment must agree across inventory and sealed Pod verification.
// A missing, nonterminal, conflicting or additional Pod leaves this single-Pod
// Job's outcome evidence unavailable.
func (r *TerminalJobLineageReader) ObserveInventory(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation,
) (*TerminalJobPodInventory, error) {
	if r == nil || r.nativeAdmission {
		return nil, jobledger.ErrUnavailable
	}
	return r.observeInventory(ctx, ticket, physical, observation, nil)
}

func (r *TerminalJobLineageReader) CheckNativeTerminalJob(ctx context.Context, ticket jobledger.Ticket,
	physical jobledger.Physical, observation kubeobserve.JobObservation,
) error {
	if r == nil || !r.nativeAdmission {
		return jobledger.ErrUnavailable
	}
	_, _, err := r.openTerminalJob(ctx, ticket, physical, observation)
	return err
}

// ObserveNativeInventory binds both complete Kubernetes Pod snapshots to the
// one candidate in the Job's WAL-confirmed, closed admission set.
func (r *TerminalJobLineageReader) ObserveNativeInventory(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation, cut jobledger.PodAdmissionCut,
) (*TerminalJobPodInventory, error) {
	if r == nil || !r.nativeAdmission || !nativeTerminalCut(cut, ticket, physical) {
		return nil, jobledger.ErrUnavailable
	}
	return r.observeInventory(ctx, ticket, physical, observation, &cut.Candidates[0])
}

func (r *TerminalJobLineageReader) observeInventory(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical,
	observation kubeobserve.JobObservation, registered *jobledger.PodAttemptCandidate,
) (*TerminalJobPodInventory, error) {
	entry, job, err := r.openTerminalJob(ctx, ticket, physical, observation)
	if err != nil {
		return nil, err
	}
	phase := singleTerminalJobPodPhase(job)
	if phase == "" || phase != singleTerminalJobPodPhase(observation) {
		return nil, jobledger.ErrUnavailable
	}
	opening, err := r.pods.ListJobPods(ctx, job.Name, job.UID)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	pod, ok := singleTerminalJobPod(opening, phase)
	if !ok {
		return nil, jobledger.ErrUnavailable
	}
	lineage, err := r.verifyTerminalPod(ctx, ticket, job, pod, registered)
	if err != nil || lineage.Birth.Pod.Phase != phase ||
		(entry.Admission.Trusted() && (!entry.HasTrustedAdmission() || entry.Admission.ManifestDigest != lineage.Launch.ManifestDigest)) {
		return nil, jobledger.ErrUnavailable
	}
	var fenceDispatch *kubeobserve.JobFenceCreateAuditEvidence
	if r.fenceAudit != nil && entry.FenceClaimed {
		fenceDispatch, err = r.fenceAudit.confirmRetainedRun(ctx, entry)
		if err != nil {
			return nil, err
		}
	}
	closing, err := r.pods.ListJobPods(ctx, job.Name, job.UID)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	retained, ok := singleTerminalJobPod(closing, phase)
	if !ok || retained != pod {
		return nil, jobledger.ErrUnavailable
	}
	latest, err := r.jobs.Get(ctx, terminalJobQuery(ticket, physical))
	if err != nil || !sameTerminalJob(latest, job) || singleTerminalJobPodPhase(latest) != phase {
		return nil, jobledger.ErrUnavailable
	}
	current, ok := r.readEnrolled(ctx, ticket, physical)
	if !ok || current != entry {
		return nil, jobledger.ErrUnavailable
	}
	lineage.Job = latest
	return &TerminalJobPodInventory{OpeningPodListVersion: opening.ResourceVersion, ClosingPodListVersion: closing.ResourceVersion,
		FenceClaimed: entry.FenceClaimed, FenceDispatch: fenceDispatch, Lineage: lineage}, nil
}

func nativeTerminalCut(cut jobledger.PodAdmissionCut, ticket jobledger.Ticket, physical jobledger.Physical) bool {
	return cut.Job.Ticket == ticket && cut.Job.JobUID == physical.UID && jwsv1.ValidJTI(cut.Job.ActivationID) &&
		sha256Pattern.MatchString(cut.Job.ProfileDigest) && len(cut.Candidates) == 1 &&
		!cut.PreregisteredAt.IsZero() && !cut.ClosedAt.Before(cut.PreregisteredAt)
}

func singleTerminalJobPodPhase(job kubeobserve.JobObservation) kubeobserve.PodPhase {
	if job.Terminating != 0 || job.UncountedPods != 0 {
		return ""
	}
	switch {
	case job.Succeeded == 1 && job.Failed == 0:
		return kubeobserve.PodSucceeded
	case job.Succeeded == 0 && job.Failed == 1:
		return kubeobserve.PodFailed
	default:
		return ""
	}
}

func singleTerminalJobPod(snapshot kubeobserve.Snapshot, phase kubeobserve.PodPhase) (TerminalJobPodIdentity, bool) {
	if len(snapshot.Pods) != 1 {
		return TerminalJobPodIdentity{}, false
	}
	pod := snapshot.Pods[0]
	if pod.Phase != phase || pod.DeletionTimestamp != nil || !jwsv1.ValidJTI(string(pod.UID)) {
		return TerminalJobPodIdentity{}, false
	}
	return TerminalJobPodIdentity{Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion}, true
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type terminalPodAdmissionJournal interface {
	ClosePodAdmission(context.Context, Gate, PodAdmissionJob) (PodAdmissionCut, error)
}

// TerminalPodReader confirms the registered Pod from a complete namespace
// inventory and a point read at the listed resource version.
type TerminalPodReader interface {
	ListJobPods(context.Context, string, kubeobserve.UID) (kubeobserve.Snapshot, error)
	VerifyRegisteredTerminalJobPod(context.Context, kubeobserve.RegisteredTerminalJobPodQuery) error
}

type terminalPodAdmission struct {
	journal      terminalPodAdmissionJournal
	reader       TerminalPodReader
	activationID string
	profile      string
}

// WithTerminalPodAdmission enforces a closed, preregistered Pod attempt set for
// the installed admission profile before the owner's terminal outcome write.
func (o *Owner) WithTerminalPodAdmission(reader TerminalPodReader, activationID, profileDigest string) (*Owner, error) {
	journal, ok := o.journal.(terminalPodAdmissionJournal)
	if o.terminal == nil || !ok || reader == nil || !jwsv1.ValidJTI(activationID) || !digestPattern.MatchString(profileDigest) {
		return nil, ErrInvalid
	}
	verifier := *o.terminal
	verifier.admission = &terminalPodAdmission{journal: journal, reader: reader, activationID: activationID, profile: profileDigest}
	configured := *o
	configured.terminal = &verifier
	return &configured, nil
}

func (a *terminalPodAdmission) verify(ctx context.Context, gate Gate, entry Entry, state State) error {
	job := PodAdmissionJob{Ticket: entry.Ticket, JobUID: entry.Object.UID,
		ActivationID: a.activationID, ProfileDigest: a.profile}
	cut, err := a.journal.ClosePodAdmission(ctx, gate, job)
	if err != nil {
		return err
	}
	if cut.Job != job || cut.PreregisteredAt.IsZero() || cut.ClosedAt.Before(cut.PreregisteredAt) || len(cut.Candidates) != 1 {
		return ErrUnavailable
	}
	candidate := cut.Candidates[0]
	inventory, err := a.reader.ListJobPods(ctx, job.Ticket.Slot.Name, kubeobserve.UID(job.JobUID))
	if err != nil || inventory.ResourceVersion == "" || len(inventory.Pods) != 1 {
		return ErrUnavailable
	}
	pod := inventory.Pods[0]
	phase := kubeobserve.PodFailed
	if state == Succeeded {
		phase = kubeobserve.PodSucceeded
	}
	if !candidate.valid(job.JobUID) || pod.Name != candidate.PodName || string(pod.UID) != candidate.PodUID ||
		pod.Namespace != job.Ticket.Slot.Namespace || pod.DeletionTimestamp != nil || pod.Phase != phase || pod.ResourceVersion == "" {
		return ErrUnavailable
	}
	if err := a.reader.VerifyRegisteredTerminalJobPod(ctx, kubeobserve.RegisteredTerminalJobPodQuery{
		JobName: job.Ticket.Slot.Name, JobUID: kubeobserve.UID(job.JobUID), PodName: pod.Name, PodUID: pod.UID,
		ResourceVersion: pod.ResourceVersion, ServiceAccountName: job.Ticket.Scope.Address.ApplicationID,
		FinalCreateDigest: candidate.ShapeDigest, Phase: phase,
	}); err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

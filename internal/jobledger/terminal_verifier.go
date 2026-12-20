// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

var ErrOutcomePending = errors.New("job effect has no terminal observation")

// JobStatusReader independently observes the exact UID and command marker in
// Kubernetes using the configured namespace lifetime and read identity.
type JobStatusReader interface {
	Get(context.Context, kubeobserve.JobQuery) (kubeobserve.JobObservation, error)
}

// TerminalAuthority confirms runtime lineage, manifest, applied bindings,
// effect drain, and retention for the exact Job and issued fence attempt.
type TerminalAuthority interface {
	ConfirmOutcome(context.Context, Ticket, Physical, bool, kubeobserve.JobObservation) (TerminalOutcome, error)
}

type terminalVerifier struct {
	journal   JobOutcomeJournal
	reader    JobStatusReader
	readPlan  func(context.Context, Ticket) error
	authority TerminalAuthority
	admission *terminalPodAdmission
}

// WithTerminal configures outcome verification against the same journal that
// admitted the run. Neither the controller nor the Kubernetes condition alone
// supplies execution evidence.
func (o *Owner) WithTerminal(reader JobStatusReader, authority TerminalAuthority) (*Owner, error) {
	if authority == nil {
		return nil, ErrInvalid
	}
	return o.withTerminal(reader, authority, nil)
}

// WithTerminalReadback lets an installed owner inspect a native Job and its
// original plan while the terminal execution authority is unavailable. It can
// recover an existing WAL outcome, but cannot record a new one.
func (o *Owner) WithTerminalReadback(reader JobStatusReader, readPlan func(context.Context, Ticket) error) (*Owner, error) {
	if readPlan == nil {
		return nil, ErrInvalid
	}
	return o.withTerminal(reader, nil, readPlan)
}

func (o *Owner) withTerminal(reader JobStatusReader, authority TerminalAuthority, readPlan func(context.Context, Ticket) error) (*Owner, error) {
	journal, ok := o.journal.(JobOutcomeJournal)
	if !ok || reader == nil {
		return nil, ErrInvalid
	}
	configured := *o
	configured.terminal = &terminalVerifier{journal: journal, reader: reader, authority: authority, readPlan: readPlan}
	return &configured, nil
}

// Settle records terminal evidence in the current open epoch or while an
// authorized successor is draining a predecessor under its closed gate.
func (o *Owner) Settle(ctx context.Context, gate Gate, key Key) (OutcomeRecord, error) {
	if !gate.valid() || gate.Scope != o.scope || !key.valid() || !key.inside(o.scope) {
		return OutcomeRecord{}, ErrInvalid
	}
	if o.terminal == nil {
		return OutcomeRecord{}, ErrUnavailable
	}
	if err := o.authorizeSettlement(ctx, gate); err != nil {
		return OutcomeRecord{}, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return OutcomeRecord{}, err
	}
	entry, err := o.journal.Read(ctx, key)
	if err != nil {
		return OutcomeRecord{}, err
	}
	if entry == nil || entry.State == Reserved {
		return OutcomeRecord{}, ErrOutcomePending
	}
	ticket := entry.Ticket
	if ticket.Key != key || ticket.Scope != o.scope ||
		(!gate.Pair.advances(ticket.Pair) && !(gate.Open && gate.Pair == ticket.Pair)) {
		return OutcomeRecord{}, ErrDenied
	}
	if entry.State != Created || !entry.Object.valid() || entry.Object.Kind != PhysicalRun {
		return OutcomeRecord{}, ErrConflict
	}
	if gate.Open {
		if err := o.authority.AuthorizeRun(ctx, gate, key, ticket.DefinitionDigest); err != nil {
			return OutcomeRecord{}, err
		}
	}
	prior, err := o.terminal.journal.ReadOutcome(ctx, key)
	if err != nil {
		return OutcomeRecord{}, err
	}
	if prior != nil {
		if prior.Ticket != ticket || prior.JobUID != entry.Object.UID {
			return OutcomeRecord{}, ErrUnavailable
		}
		if err := o.checkSettlement(ctx, gate); err != nil {
			return OutcomeRecord{}, err
		}
		return *prior, nil
	}
	outcome, err := o.verifyTerminal(ctx, gate, *entry)
	if err != nil {
		return OutcomeRecord{}, err
	}
	if err := o.checkSettlement(ctx, gate); err != nil {
		return OutcomeRecord{}, err
	}
	record, err := o.terminal.journal.RecordOutcome(ctx, gate, ticket, entry.Object.UID, outcome)
	if err != nil {
		return OutcomeRecord{}, err
	}
	if err := o.checkSettlement(ctx, gate); err != nil {
		return OutcomeRecord{}, err
	}
	return record, nil
}

func (o *Owner) authorizeSettlement(ctx context.Context, gate Gate) error {
	if gate.Open {
		gate.Open = false
		return o.authority.AuthorizeGate(ctx, ReadOpenGate, gate)
	}
	return o.authority.AuthorizeGate(ctx, SealRun, gate)
}

func (o *Owner) checkSettlement(ctx context.Context, gate Gate) error {
	if err := o.authorizeSettlement(ctx, gate); err != nil {
		return err
	}
	return o.checkGate(ctx, gate)
}

func (o *Owner) verifyTerminal(ctx context.Context, gate Gate, entry Entry) (TerminalOutcome, error) {
	ticket, job := entry.Ticket, entry.Object
	observation, err := o.terminal.readJob(ctx, ticket, job)
	if err != nil {
		return TerminalOutcome{}, err
	}
	state, completedAt, err := NativeOutcome(observation)
	if err != nil {
		return TerminalOutcome{}, err
	}
	if o.terminal.readPlan != nil {
		if err := o.terminal.readPlan(ctx, ticket); err != nil {
			return TerminalOutcome{}, err
		}
	}
	if o.terminal.authority == nil {
		return TerminalOutcome{}, ErrUnavailable
	}
	outcome, err := o.terminal.authority.ConfirmOutcome(ctx, ticket, job, entry.FenceClaimed, observation)
	if err != nil {
		return TerminalOutcome{}, err
	}
	if outcome.State != state || !outcome.CompletedAt.Equal(completedAt) || !entry.Admission.acceptsRuntimeImage(outcome.RuntimeImageDigest) ||
		(entry.FenceClaimed && !outcome.FenceDispatchClosed) {
		return TerminalOutcome{}, ErrDenied
	}
	retained, err := o.backend.Read(ctx, ticket)
	if err != nil || retained != job {
		return TerminalOutcome{}, ErrUnavailable
	}
	// The authority's proof applies to the opening Kubernetes version.
	latest, err := o.terminal.readJob(ctx, ticket, job)
	if err != nil || latest.ResourceVersion != observation.ResourceVersion || ctx.Err() != nil {
		return TerminalOutcome{}, ErrUnavailable
	}
	if admission := o.terminal.admission; admission != nil {
		if err := o.checkSettlement(ctx, gate); err != nil {
			return TerminalOutcome{}, err
		}
		if err := admission.verify(ctx, gate, entry, state); err != nil {
			return TerminalOutcome{}, err
		}
		latest, err = o.terminal.readJob(ctx, ticket, job)
		if err != nil || latest.ResourceVersion != observation.ResourceVersion || ctx.Err() != nil {
			return TerminalOutcome{}, ErrUnavailable
		}
	}
	return outcome, nil
}

func (v *terminalVerifier) readJob(ctx context.Context, ticket Ticket, job Physical) (kubeobserve.JobObservation, error) {
	observation, err := v.reader.Get(ctx, kubeobserve.JobQuery{
		Name: ticket.Slot.Name, UID: kubeobserve.UID(job.UID), CommandMarker: ticket.RunMarker,
	})
	if err != nil || observation.Name != ticket.Slot.Name || observation.Namespace != ticket.Slot.Namespace ||
		string(observation.NamespaceUID) != ticket.Slot.NamespaceUID || string(observation.UID) != job.UID {
		return kubeobserve.JobObservation{}, ErrUnavailable
	}
	return observation, nil
}

// NativeOutcome validates the terminal condition and time. Runtime lineage,
// manifest, applied bindings and drain still require independent proof.
func NativeOutcome(job kubeobserve.JobObservation) (State, time.Time, error) {
	if job.DeletionTimestamp != nil || job.Suspend == nil || *job.Suspend || job.ResourceVersion == "" {
		return "", time.Time{}, ErrDenied
	}
	var state State
	var completion *time.Time
	for _, condition := range job.Conditions {
		if condition.Status != "True" || (condition.Type != "Complete" && condition.Type != "Failed") {
			continue
		}
		if state != "" {
			return "", time.Time{}, ErrDenied
		}
		if condition.Type == "Complete" {
			state, completion = Succeeded, job.CompletionTime
		} else {
			state, completion = Failed, condition.LastTransitionTime
		}
	}
	if state == "" || job.Active != 0 || job.Terminating != 0 || job.UncountedPods != 0 {
		return "", time.Time{}, ErrOutcomePending
	}
	if completion == nil || completion.Unix() <= 0 || completion.After(time.Now()) ||
		(job.StartTime != nil && completion.Before(*job.StartTime)) ||
		(state == Succeeded && job.Succeeded != 1) || (state == Failed && (job.Succeeded != 0 || job.Failed < 1)) {
		return "", time.Time{}, ErrDenied
	}
	return state, completion.UTC(), nil
}

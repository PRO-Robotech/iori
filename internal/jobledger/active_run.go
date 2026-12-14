// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
)

// ActiveRunQuery asks whether an exact native Job belongs to the currently
// authorized launch. Slot and JobUID are comparison inputs from Pod provenance.
// DefinitionDigest identifies the Iori component and ChangeDigest identifies
// its canonical approved template before Kubernetes applies defaults.
type ActiveRunQuery struct {
	Gate                           Gate
	Key                            Key
	DefinitionDigest, ChangeDigest string
	Slot                           Slot
	JobUID                         string
}

// ObserveActiveRun confirms lineage in the current open gate. If Kubernetes
// already created the reserved Job, the owner can record its observed UID with
// WAL confirmation before returning. It never dispatches a Kubernetes effect.
// The caller separately verifies the live Pod UID, phase and admission record.
func (o *Owner) ObserveActiveRun(ctx context.Context, q ActiveRunQuery) error {
	if !o.validGate(q.Gate, true) || q.Gate.Pair.Revision < 1 || !q.Key.valid() || !q.Key.inside(o.scope) ||
		!digestPattern.MatchString(q.DefinitionDigest) || !digestPattern.MatchString(q.ChangeDigest) ||
		!q.Slot.valid() || q.Slot.Namespace != q.Key.Address.AccountID || q.Slot.Name != JobName(q.Key) ||
		!referencePattern.MatchString(q.JobUID) {
		return ErrInvalid
	}
	if err := o.authority.AuthorizeRun(ctx, q.Gate, q.Key, q.DefinitionDigest); err != nil {
		return err
	}
	if err := o.checkGate(ctx, q.Gate); err != nil {
		return err
	}
	entry, err := o.journal.Read(ctx, q.Key)
	if err != nil {
		return err
	}
	if entry == nil || !q.matches(entry.Ticket) || entry.FenceClaimed || (entry.State != Reserved && entry.State != Created) {
		return ErrDenied
	}
	want := Physical{Kind: PhysicalRun, UID: q.JobUID}
	if (entry.State == Created && entry.Object != want) || (entry.State == Reserved && entry.Object != (Physical{})) {
		return ErrDenied
	}
	actual, err := o.backend.Read(ctx, entry.Ticket)
	if errors.Is(err, ErrSlotEmpty) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if actual != want {
		return ErrDenied
	}
	if entry.State == Reserved {
		resolved, err := o.journal.Resolve(ctx, entry.Ticket, actual)
		if err != nil {
			return err
		}
		if resolved.Ticket != entry.Ticket || resolved.State != Created || resolved.FenceClaimed || resolved.Object != want {
			return ErrDenied
		}
	}
	if err := o.authority.AuthorizeRun(ctx, q.Gate, q.Key, q.DefinitionDigest); err != nil {
		return err
	}
	return o.checkGate(ctx, q.Gate)
}

func (q ActiveRunQuery) matches(ticket Ticket) bool {
	return ticket.valid() && ticket.Scope == q.Gate.Scope && ticket.Pair == q.Gate.Pair &&
		ticket.ControllerID == q.Gate.ControllerID && ticket.Key == q.Key && ticket.Slot == q.Slot &&
		ticket.DefinitionDigest == q.DefinitionDigest && ticket.ChangeDigest == q.ChangeDigest
}

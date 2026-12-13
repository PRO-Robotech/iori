// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

const maxJobTemplate = 512 << 10

type Owner struct {
	scope            Scope
	journal          Journal
	backend          Backend
	authority        Authority
	terminal         *terminalVerifier
	transitionSigner *fenceproof.TransitionSigner
}

func NewOwner(scope Scope, journal Journal, backend Backend, authority Authority) (*Owner, error) {
	if !scope.valid() || journal == nil || backend == nil || authority == nil {
		return nil, ErrInvalid
	}
	return &Owner{scope: scope, journal: journal, backend: backend, authority: authority}, nil
}

// WithTransitionSigner installs the dedicated proof key for policy cutovers.
func (o *Owner) WithTransitionSigner(signer *fenceproof.TransitionSigner) *Owner {
	configured := *o
	configured.transitionSigner = signer
	return &configured
}

// Close records the successor floor. A successor can prepare while its Iori
// assignment is pending; opening requires its complete signed barrier.
func (o *Owner) Close(ctx context.Context, gate Gate) (Gate, error) {
	if !o.validGate(gate, false) {
		return Gate{}, ErrInvalid
	}
	if err := o.authority.AuthorizeGate(ctx, CloseGate, gate); err != nil {
		return Gate{}, err
	}
	return o.journal.Close(ctx, gate)
}

func (o *Owner) Open(ctx context.Context, gate Gate, barrier BarrierSubmission) (Gate, error) {
	if !o.validGate(gate, false) {
		return Gate{}, ErrInvalid
	}
	permit, err := o.authority.AuthorizeOpen(ctx, gate, barrier)
	if err != nil {
		return Gate{}, err
	}
	if !permit.valid() || !permit.Admission.matches(gate) {
		return Gate{}, ErrUnavailable
	}
	if !time.Now().Before(permit.ExpiresAt) {
		return Gate{}, ErrStale
	}
	return o.journal.Open(ctx, gate, permit)
}

// ReadOpen recovers an accepted opening after the caller lost its response,
// including when the evidence used for that transition has since expired.
func (o *Owner) ReadOpen(ctx context.Context, gate Gate) (Gate, error) {
	if !o.validGate(gate, false) {
		return Gate{}, ErrInvalid
	}
	accepted := gate
	accepted.Open = true
	activation, err := o.authority.ReadOpenActivation(ctx, accepted)
	if err != nil {
		return Gate{}, err
	}
	if err := o.checkOpenActivation(ctx, accepted, activation); err != nil {
		return Gate{}, err
	}
	readback, err := o.authority.ReadOpenActivation(ctx, accepted)
	if err != nil {
		return Gate{}, err
	}
	if readback != activation {
		return Gate{}, ErrStale
	}
	return accepted, nil
}

// Pending returns the unresolved physical reservations after closing. A
// created Job remains unresolved until a separate authority proves its outcome.
func (o *Owner) Pending(ctx context.Context, gate Gate) ([]Entry, error) {
	if !o.validGate(gate, false) {
		return nil, ErrInvalid
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return nil, err
	}
	rows, err := o.journal.Pending(ctx, o.scope)
	if err != nil {
		return nil, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return nil, err
	}
	return rows, nil
}

// Start admits a single CREATE for a new logical run. After an uncertain
// outcome every repeat reads the original name and markers instead of sending
// the CREATE again.
func (o *Owner) Start(ctx context.Context, gate Gate, key Key, definition string) (Entry, error) {
	if !o.validGate(gate, true) || !key.valid() || !key.inside(o.scope) || !digestPattern.MatchString(definition) {
		return Entry{}, ErrInvalid
	}
	if err := o.authority.AuthorizeRun(ctx, gate, key, definition); err != nil {
		return Entry{}, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return Entry{}, err
	}
	prior, err := o.journal.Read(ctx, key)
	if err != nil {
		return Entry{}, err
	}
	if prior != nil {
		if prior.Ticket.Key != key || prior.Ticket.DefinitionDigest != definition {
			return Entry{}, ErrConflict
		}
		return o.recognizeRun(ctx, gate, *prior)
	}
	plan, admission, err := o.authority.Plan(ctx, gate, key, definition)
	if err != nil {
		return Entry{}, err
	}
	if !admission.matches(gate) {
		return Entry{}, ErrUnavailable
	}
	ticket, pod, err := renderTicket(gate, key, definition, plan)
	if err != nil {
		return Entry{}, err
	}
	if err := o.backend.ValidateRun(ticket, pod); err != nil {
		return Entry{}, err
	}
	entry, dispatch, err := o.journal.Reserve(ctx, ticket, admission)
	if err != nil {
		return Entry{}, err
	}
	if entry.Ticket != ticket {
		return Entry{}, ErrUnavailable
	}
	if dispatch {
		if entry.State != Reserved || entry.FenceClaimed || entry.Admission != admission {
			return Entry{}, ErrUnavailable
		}
		if err := o.authority.AuthorizeDispatch(ctx, admission, key, definition); err != nil {
			return Entry{}, err
		}
		if err := o.checkOpenActivation(ctx, gate, admission.ActivationBundleDigest); err != nil {
			return Entry{}, err
		}
		if !admission.Fresh(time.Now()) {
			return Entry{}, ErrStale
		}
		// The authoritative read recovers a lost response and also reports a
		// retained sentinel when a successor won the same-name arbitration.
		_ = o.backend.Create(ctx, ticket, pod)
	}
	return o.recognizeRun(ctx, gate, entry)
}

func (o *Owner) checkOpenActivation(ctx context.Context, gate Gate, expected string) error {
	actual, err := o.journal.ReadOpenActivation(ctx, gate)
	if err != nil {
		return err
	}
	if actual != expected {
		return ErrStale
	}
	return nil
}

// Seal allocates the one-way, suspended occupant of an unresolved old slot.
// Once either contender owns the immutable name, the other CREATE can no
// longer change the slot while the installation maintains retention.
func (o *Owner) Seal(ctx context.Context, gate Gate, key Key) (Entry, error) {
	if !o.validGate(gate, false) || !key.valid() || !key.inside(o.scope) {
		return Entry{}, ErrInvalid
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return Entry{}, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return Entry{}, err
	}
	entry, err := o.journal.Read(ctx, key)
	if err != nil {
		return Entry{}, err
	}
	if entry == nil || entry.Ticket.Key != key || entry.Ticket.Scope != o.scope || !gate.Pair.advances(entry.Ticket.Pair) {
		return Entry{}, ErrStale
	}
	actual, err := o.recognize(ctx, *entry)
	if errors.Is(err, ErrSlotEmpty) && !entry.FenceClaimed {
		if err := o.dispatchFence(ctx, gate, entry.Ticket); err != nil {
			return Entry{}, err
		}
		actual, err = o.recognize(ctx, *entry)
	}
	if err != nil {
		return Entry{}, err
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return Entry{}, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return Entry{}, err
	}
	return actual, nil
}

func (o *Owner) dispatchFence(ctx context.Context, gate Gate, ticket Ticket) error {
	if backend, ok := o.backend.(fenceDispatchBackend); ok {
		journal, ok := o.journal.(fenceDispatchJournal)
		if !ok {
			return ErrUnavailable
		}
		send, err := backend.PrepareFenceDispatch(ctx, ticket)
		if err != nil {
			return err
		}
		if send == nil {
			return ErrUnavailable
		}
		if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
			return err
		}
		// The journal checks the same closed gate when spending the permit.
		// A later close still has to account for this exact reserved name.
		dispatch, err := journal.ClaimFenceDispatch(ctx, gate, ticket)
		if err != nil || dispatch == (FenceDispatch{}) {
			return err
		}
		if dispatch.Gate != gate || !dispatch.valid(ticket) {
			return ErrUnavailable
		}
		_ = send(ctx, dispatch.AuditID)
		return nil
	}
	backend, ok := o.backend.(legacyFenceBackend)
	if !ok {
		return ErrUnavailable
	}
	send, err := backend.PrepareFence(ctx, ticket)
	if err != nil {
		return err
	}
	if send == nil {
		return ErrUnavailable
	}
	if err := o.authority.AuthorizeGate(ctx, SealRun, gate); err != nil {
		return err
	}
	claimed, err := o.journal.ClaimFence(ctx, gate, ticket)
	if err == nil && claimed {
		_ = send(ctx)
	}
	return err
}

func (o *Owner) recognize(ctx context.Context, entry Entry) (Entry, error) {
	if entry.State != Reserved {
		return entry, nil
	}
	physical, err := o.backend.Read(ctx, entry.Ticket)
	if err != nil {
		return Entry{}, err
	}
	if !physical.valid() {
		return Entry{}, ErrUnavailable
	}
	return o.journal.Resolve(ctx, entry.Ticket, physical)
}

func (o *Owner) recognizeRun(ctx context.Context, gate Gate, entry Entry) (Entry, error) {
	result, err := o.recognize(ctx, entry)
	if err != nil {
		return Entry{}, err
	}
	if err := o.authority.AuthorizeRun(ctx, gate, entry.Ticket.Key, entry.Ticket.DefinitionDigest); err != nil {
		return Entry{}, err
	}
	if err := o.checkGate(ctx, gate); err != nil {
		return Entry{}, err
	}
	return result, nil
}

func (o *Owner) validGate(gate Gate, open bool) bool {
	return gate.valid() && gate.Scope == o.scope && gate.Open == open
}

func (o *Owner) checkGate(ctx context.Context, expected Gate) error {
	actual, err := o.journal.ReadGate(ctx, o.scope)
	if err != nil {
		return err
	}
	if actual == nil || *actual != expected {
		return ErrStale
	}
	return nil
}

// JobName is stable across controllers, generations and physical placements.
// The journal still binds the resulting name to one exact Namespace UID.
func JobName(key Key) string {
	raw, _ := json.Marshal(key)
	return "iori-job-" + hashBytes(append([]byte("iori/job/name/v1\x00"), raw...))[:52]
}

func renderTicket(gate Gate, key Key, definition string, plan Plan) (Ticket, json.RawMessage, error) {
	if len(plan.PodTemplate) < 2 || len(plan.PodTemplate) > maxJobTemplate {
		return Ticket{}, nil, ErrDenied
	}
	pod, err := jcs.Transform(plan.PodTemplate)
	if err != nil || len(pod) < 2 || pod[0] != '{' {
		return Ticket{}, nil, ErrDenied
	}
	name := JobName(key)
	if plan.Slot.Name != "" && plan.Slot.Name != name {
		return Ticket{}, nil, ErrDenied
	}
	plan.Slot.Name = name
	ticket := Ticket{Key: key, Scope: gate.Scope, Pair: gate.Pair, ControllerID: gate.ControllerID,
		DefinitionDigest: definition, ChangeDigest: "sha256:" + hashBytes(pod), ImageDigest: plan.ImageDigest, Slot: plan.Slot}
	identity, err := json.Marshal(ticket)
	if err != nil {
		return Ticket{}, nil, ErrDenied
	}
	ticket.RunMarker = "run-" + hashBytes(append([]byte("iori/job/run/v1\x00"), identity...))
	ticket.FenceMarker = "fence-" + hashBytes(append([]byte("iori/job/fence/v1\x00"), identity...))
	if !ticket.valid() {
		return Ticket{}, nil, ErrDenied
	}
	return ticket, pod, nil
}

func hashBytes(input []byte) string {
	digest := sha256.Sum256(input)
	return hex.EncodeToString(digest[:])
}

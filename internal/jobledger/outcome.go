// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OutcomeBinding identifies an applied reference by its environment slot.
type OutcomeBinding struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Slot    string `json:"slot"`
}

// TerminalOutcome is the terminal and drained execution proven by the
// owner's trusted evidence adapter. A successful outcome includes the
// complete binding set, even when empty.
type TerminalOutcome struct {
	State                                                State
	RuntimeImageDigest, ExecutionEvidenceRef, OutcomeRef string
	CompletedAt                                          time.Time
	Bindings                                             []OutcomeBinding
	FenceDispatchClosed                                  bool
}

// OutcomeRecord binds terminal evidence to the original ticket and real Job.
type OutcomeRecord struct {
	Ticket  Ticket
	JobUID  string
	Outcome TerminalOutcome
}

// JobOutcomeJournal returns immutable, WAL-confirmed execution evidence.
// RecordOutcome is restricted to the owner path after independent verification.
type JobOutcomeJournal interface {
	RecordOutcome(context.Context, Gate, Ticket, string, TerminalOutcome) (OutcomeRecord, error)
	ReadOutcome(context.Context, Key) (*OutcomeRecord, error)
}

var (
	executionRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	bindingSlotPattern  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	bindingSecretID     = regexp.MustCompile(`^ise-[0-9a-hjkmnp-tv-z]{17}$`)
	bindingConfigID     = regexp.MustCompile(`^icf-[0-9a-hjkmnp-tv-z]{17}$`)
)

const maxOutcomeBindings = 32

// Canonical validates the terminal evidence fields and orders bindings by
// slot without modifying the input. Native execution and drain verification
// remain the responsibility of the trusted adapter.
func (o TerminalOutcome) Canonical() (TerminalOutcome, error) {
	if (o.State != Succeeded && o.State != Failed) || !digestPattern.MatchString(o.RuntimeImageDigest) ||
		!executionRefPattern.MatchString(o.ExecutionEvidenceRef) || !referencePattern.MatchString(o.OutcomeRef) ||
		o.CompletedAt.Unix() <= 0 || o.CompletedAt.UTC().Year() > 9999 ||
		len(o.Bindings) > maxOutcomeBindings || (o.State == Succeeded && o.Bindings == nil) {
		return TerminalOutcome{}, ErrInvalid
	}
	o.CompletedAt = o.CompletedAt.UTC()
	o.Bindings = append(make([]OutcomeBinding, 0, len(o.Bindings)), o.Bindings...)
	slices.SortFunc(o.Bindings, func(a, b OutcomeBinding) int { return strings.Compare(a.Slot, b.Slot) })
	for i, binding := range o.Bindings {
		if !binding.valid() || (i > 0 && o.Bindings[i-1].Slot == binding.Slot) {
			return TerminalOutcome{}, ErrInvalid
		}
	}
	return o, nil
}

func (o TerminalOutcome) equal(other TerminalOutcome) bool {
	return o.State == other.State && o.RuntimeImageDigest == other.RuntimeImageDigest &&
		o.ExecutionEvidenceRef == other.ExecutionEvidenceRef && o.OutcomeRef == other.OutcomeRef &&
		o.CompletedAt.Equal(other.CompletedAt) && slices.Equal(o.Bindings, other.Bindings) &&
		o.FenceDispatchClosed == other.FenceDispatchClosed
}

func (b OutcomeBinding) valid() bool {
	if !bindingSlotPattern.MatchString(b.Slot) {
		return false
	}
	if b.Kind == "database" {
		return referencePattern.MatchString(b.ID) && referencePattern.MatchString(b.Version)
	}
	version, err := strconv.ParseInt(b.Version, 10, 64)
	if err != nil || version <= 0 || strconv.FormatInt(version, 10) != b.Version {
		return false
	}
	return (b.Kind == "secret" && bindingSecretID.MatchString(b.ID)) ||
		(b.Kind == "config" && b.Slot != "DATABASE_URL" && bindingConfigID.MatchString(b.ID))
}

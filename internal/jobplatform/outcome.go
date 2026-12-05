// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"encoding/json"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const maxWireOutcomeBindings = 32

var nativeToken = regexp.MustCompile(`^[!-~]{1,512}$`)

type terminalInput struct {
	Ticket       ticketWire      `json:"ticket"`
	Physical     physicalWire    `json:"physical"`
	FenceClaimed bool            `json:"fenceClaimed"`
	Observation  observationWire `json:"observation"`
}

type physicalWire struct {
	UID  string `json:"uid"`
	Kind string `json:"kind"`
}

type conditionWire struct {
	Type               string     `json:"type"`
	Status             string     `json:"status"`
	LastTransitionTime *time.Time `json:"lastTransitionTime"`
}

type observationWire struct {
	Name              string          `json:"name"`
	Namespace         string          `json:"namespace"`
	NamespaceUID      string          `json:"namespaceUid"`
	UID               string          `json:"uid"`
	ResourceVersion   string          `json:"resourceVersion"`
	DeletionTimestamp *time.Time      `json:"deletionTimestamp"`
	Suspend           *bool           `json:"suspend"`
	Active            int32           `json:"active"`
	Succeeded         int32           `json:"succeeded"`
	Failed            int32           `json:"failed"`
	StartTime         *time.Time      `json:"startTime"`
	CompletionTime    *time.Time      `json:"completionTime"`
	Conditions        []conditionWire `json:"conditions"`
}

type terminalReply struct {
	State                jobledger.State   `json:"state"`
	RuntimeImageDigest   string            `json:"runtimeImageDigest"`
	ExecutionEvidenceRef string            `json:"executionEvidenceRef"`
	OutcomeRef           string            `json:"outcomeRef"`
	CompletedAt          string            `json:"completedAt"`
	Bindings             []json.RawMessage `json:"bindings"`
	RuntimeImageVerified bool              `json:"runtimeImageVerified"`
	PodLineageVerified   bool              `json:"podLineageVerified"`
	BindingsVerified     bool              `json:"bindingsVerified"`
	EffectsDrained       bool              `json:"effectsDrained"`
	SlotRetained         bool              `json:"slotRetained"`
	FenceDispatchClosed  bool              `json:"fenceDispatchClosed"`
}

// ConfirmOutcome requires a second authority to corroborate terminal runtime
// lineage and image, applied bindings, retained name and permanent effect drain
// for the exact ticket. The native status only identifies an outcome candidate.
func (c *Client) ConfirmOutcome(ctx context.Context, ticket jobledger.Ticket, physical jobledger.Physical, fenceClaimed bool,
	observation kubeobserve.JobObservation,
) (jobledger.TerminalOutcome, error) {
	if !validTicket(ticket) || physical.Kind != jobledger.PhysicalRun || !jwsv1.ValidID(physical.UID) {
		return jobledger.TerminalOutcome{}, jobledger.ErrDenied
	}
	wantState, wantTime, ok := terminalCandidate(ticket.Slot, physical.UID, observation)
	if !ok {
		return jobledger.TerminalOutcome{}, jobledger.ErrUnavailable
	}
	input := terminalInput{Ticket: wireTicket(ticket), Physical: physicalWire(physical), FenceClaimed: fenceClaimed,
		Observation: wireObservation(observation)}
	response, err := c.read(ctx, confirmRun, input, true)
	if err != nil {
		return jobledger.TerminalOutcome{}, err
	}
	outcome, ok := decodeTerminalOutcome(response, wantState, wantTime, fenceClaimed)
	if !ok || ctx.Err() != nil {
		return jobledger.TerminalOutcome{}, jobledger.ErrUnavailable
	}
	return outcome, nil
}

func terminalCandidate(slot jobledger.Slot, uid string, obs kubeobserve.JobObservation) (jobledger.State, time.Time, bool) {
	if obs.Name != slot.Name || obs.Namespace != slot.Namespace || string(obs.NamespaceUID) != slot.NamespaceUID ||
		string(obs.UID) != uid || obs.ResourceVersion == "0" || !nativeToken.MatchString(string(obs.ResourceVersion)) ||
		obs.DeletionTimestamp != nil || (obs.Suspend != nil && *obs.Suspend) || obs.Active != 0 ||
		obs.Succeeded < 0 || obs.Failed < 0 {
		return "", time.Time{}, false
	}
	seen := make(map[string]bool, len(obs.Conditions))
	var state jobledger.State
	var transition *time.Time
	for _, condition := range obs.Conditions {
		if seen[condition.Type] || !nativeToken.MatchString(condition.Type) ||
			(condition.Status != "True" && condition.Status != "False" && condition.Status != "Unknown") {
			return "", time.Time{}, false
		}
		seen[condition.Type] = true
		if condition.Status != "True" || (condition.Type != "Complete" && condition.Type != "Failed") {
			continue
		}
		if state != "" || condition.LastTransitionTime == nil || condition.LastTransitionTime.Unix() <= 0 {
			return "", time.Time{}, false
		}
		state, transition = jobledger.Failed, condition.LastTransitionTime
		if condition.Type == "Complete" {
			state = jobledger.Succeeded
		}
	}
	completedAt := transition
	switch state {
	case jobledger.Succeeded:
		if obs.Succeeded < 1 || obs.CompletionTime == nil {
			return "", time.Time{}, false
		}
		completedAt = obs.CompletionTime
	case jobledger.Failed:
		if obs.CompletionTime != nil {
			return "", time.Time{}, false
		}
	default:
		return "", time.Time{}, false
	}
	if completedAt.Unix() <= 0 || (obs.StartTime != nil && (completedAt.Before(*obs.StartTime) || transition.Before(*obs.StartTime))) {
		return "", time.Time{}, false
	}
	return state, completedAt.UTC(), true
}

func wireObservation(obs kubeobserve.JobObservation) observationWire {
	conditions := make([]conditionWire, len(obs.Conditions))
	for i, condition := range obs.Conditions {
		conditions[i] = conditionWire(condition)
	}
	return observationWire{
		Name: obs.Name, Namespace: obs.Namespace, NamespaceUID: string(obs.NamespaceUID), UID: string(obs.UID),
		ResourceVersion: string(obs.ResourceVersion), DeletionTimestamp: obs.DeletionTimestamp, Suspend: obs.Suspend,
		Active: obs.Active, Succeeded: obs.Succeeded, Failed: obs.Failed, StartTime: obs.StartTime,
		CompletionTime: obs.CompletionTime, Conditions: conditions,
	}
}

func decodeTerminalOutcome(response receipt, state jobledger.State, completedAt time.Time, fenceClaimed bool) (jobledger.TerminalOutcome, bool) {
	var proof terminalReply
	if !decodeObject(response.Data, &proof, "state", "runtimeImageDigest", "executionEvidenceRef", "outcomeRef",
		"completedAt", "bindings", "runtimeImageVerified", "podLineageVerified", "bindingsVerified", "effectsDrained",
		"slotRetained", "fenceDispatchClosed") ||
		proof.State != state || !proof.RuntimeImageVerified || !proof.PodLineageVerified || !proof.BindingsVerified ||
		!proof.EffectsDrained || !proof.SlotRetained || (fenceClaimed && !proof.FenceDispatchClosed) ||
		len(proof.Bindings) > maxWireOutcomeBindings {
		return jobledger.TerminalOutcome{}, false
	}
	when, ok := parseUTC(proof.CompletedAt)
	observedAt, _ := parseUTC(response.ObservedAt)
	if !ok || !when.Equal(completedAt) || when.After(observedAt.Add(clockSkew)) {
		return jobledger.TerminalOutcome{}, false
	}
	bindings := make([]jobledger.OutcomeBinding, len(proof.Bindings))
	for i, raw := range proof.Bindings {
		if !decodeObject(raw, &bindings[i], "kind", "id", "version", "slot") {
			return jobledger.TerminalOutcome{}, false
		}
	}
	outcome, err := (jobledger.TerminalOutcome{
		State: proof.State, RuntimeImageDigest: proof.RuntimeImageDigest, ExecutionEvidenceRef: proof.ExecutionEvidenceRef,
		OutcomeRef: proof.OutcomeRef, CompletedAt: when, Bindings: bindings,
		FenceDispatchClosed: fenceClaimed && proof.FenceDispatchClosed,
	}).Canonical()
	return outcome, err == nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprojection

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// PhaseClients contains only the verified wire readers for the installed
// witnesses. The clients use their own pinned endpoint and mTLS credential.
type PhaseClients struct {
	Plan    *scopedplan.Client
	Profile *scopedprofile.Client
	Fence   *scopedeffect.Client
}

func (p PhaseClients) valid() bool {
	return p.Plan != nil && p.Profile != nil && p.Fence != nil
}

// ProjectionPermit exposes the claim only to the native owner's installed
// scoped authority in this process. The authority authenticates as Projection.
type ProjectionPermit struct {
	Opening, Reservation string
	Step                 uint16
	Selector             string
}

type witnessKey struct{}

const witnessCallsPerPhase = 2

type witnessState struct {
	proof    string
	opening  workloadobservation.VerifiedObservationOpening
	phases   [2]PhaseOpenings
	verified [2][witnessesPerPhase]workloadobservation.VerifiedObservationOpening
	outcomes [2][witnessesPerPhase]workloadobservation.ObservationOutcome
	permit   ProjectionPermit
	live     func(time.Time) bool
	next     int
}

func ProjectionPermitFromContext(ctx context.Context) (ProjectionPermit, bool) {
	if ctx == nil || ctx.Err() != nil {
		return ProjectionPermit{}, false
	}
	state, ok := ctx.Value(witnessKey{}).(*witnessState)
	if !ok || !state.live(time.Now()) {
		return ProjectionPermit{}, false
	}
	return state.permit, true
}

type witnessReaders struct {
	clients [2]PhaseClients
	layouts [2]PhaseLayout
}

func (w witnessReaders) ReadScopedWorkloadPlan(ctx context.Context, phase vaultprojection.ScopedWorkloadPhase,
	opening workloadobservation.VerifiedObservationOpening,
) (*vaultprojection.ScopedWorkloadPlanWitness, error) {
	state, index, err := claimWitnessCall(ctx, phase, opening, 0)
	if err != nil {
		return nil, err
	}
	client, signed := w.clients[index], state.phases[index]
	plan, err := client.Plan.Read(ctx, state.proof, signed.Plan)
	if err != nil || !state.live(time.Now()) {
		return nil, errEvidence
	}
	if plan == nil {
		return nil, nil
	}
	if plan.Plan == nil || len(plan.Outcomes) != 3 || verifyPhase(time.Now(), state.verified[index], plan.Outcomes) != nil {
		return nil, errEvidence
	}
	copy(state.outcomes[index][:3], plan.Outcomes)
	profile, outcome, err := client.Profile.Read(ctx, state.proof, workloadobservation.ProfileOpeningSet{
		After: signed.Plan.After, Profile: signed.Profile,
	}, plan.Outcomes[2])
	if err != nil || !state.live(time.Now()) {
		return nil, errEvidence
	}
	state.outcomes[index][3] = outcome
	if verifyPhase(time.Now(), state.verified[index], state.outcomes[index][:4]) != nil {
		return nil, errEvidence
	}
	return &vaultprojection.ScopedWorkloadPlanWitness{Plan: plan.Plan, Profile: profile}, nil
}

func (w witnessReaders) ReadScopedWorkloadFence(ctx context.Context, phase vaultprojection.ScopedWorkloadPhase,
	opening workloadobservation.VerifiedObservationOpening,
) (*scopedeffect.Result, error) {
	state, index, err := claimWitnessCall(ctx, phase, opening, 1)
	if err != nil {
		return nil, err
	}
	result, outcome, err := w.clients[index].Fence.Read(ctx, state.phases[index].Fence, opening.Target(), w.layouts[index].Fence,
		[]workloadobservation.ObservationOutcome{state.outcomes[index][3]})
	if err != nil || !state.live(time.Now()) {
		return nil, errEvidence
	}
	state.outcomes[index][4] = outcome
	if verifyPhase(time.Now(), state.verified[index], state.outcomes[index][:]) != nil {
		return nil, errEvidence
	}
	return &result, nil
}

func claimWitnessCall(ctx context.Context, phase vaultprojection.ScopedWorkloadPhase,
	opening workloadobservation.VerifiedObservationOpening, call int,
) (*witnessState, int, error) {
	if ctx == nil || ctx.Err() != nil || (phase != vaultprojection.ScopedWorkloadBeforeACL && phase != vaultprojection.ScopedWorkloadAfterACL) {
		return nil, 0, errEvidence
	}
	state, ok := ctx.Value(witnessKey{}).(*witnessState)
	index := int(phase) - int(vaultprojection.ScopedWorkloadBeforeACL)
	if !ok || !state.live(time.Now()) || !state.opening.SameWindow(opening) ||
		state.opening.Owner() != opening.Owner() || state.opening.SelectorDigest() != opening.SelectorDigest() ||
		state.next != index*witnessCallsPerPhase+call {
		return nil, 0, errEvidence
	}
	state.next++
	return state, index, nil
}

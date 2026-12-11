// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/guardrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const guardObservationCloseType = "iori-workload-observation-guard-close+jwt"

type guardSignedJournal interface {
	Authority() [sha256.Size]byte
	CheckObservationEpoch(context.Context, walauthority.ObservationWindow) error
	SealConfirmedOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [sha256.Size]byte, []uint16) error
}

var _ guardSignedJournal = (*walauthority.EtcdObservationJournal)(nil)

// GuardOpenings carries one signed opening per installed step and a separate
// signed handle addressed to the Guard for closing the same window.
type GuardOpenings struct {
	Openings     []string `json:"openings"`
	CloseHandle  string   `json:"closeHandle"`
	RenderTarget []byte   `json:"renderTarget,omitempty"`
}

// BeginSigned is used after the caller's Guard enrollment and the delivery
// proof have been verified. The coordinator derives the target and selectors
// from its installed configuration and the verified operation.
func (c *GuardCoordinator) BeginSigned(ctx context.Context, metadata workloadgrant.VerifiedSignedMetadata,
	signer *ObservationOpeningSigner) (GuardOpenings, error) {
	if c == nil || ctx == nil || signer == nil {
		return GuardOpenings{}, walauthority.ErrObservationInvalid
	}
	if _, ok := c.signedJournal(signer.trust); !ok {
		return GuardOpenings{}, walauthority.ErrObservationInvalid
	}
	observation, err := c.begin(ctx, guardOperationFromMetadata(metadata), true)
	if err != nil {
		return GuardOpenings{}, err
	}
	openings := make([]string, len(c.config.Graph.steps))
	for i := range openings {
		openings[i], err = signer.Sign(c.now(), observation, uint16(i+1))
		if err != nil {
			return GuardOpenings{}, walauthority.ErrObservationUnavailable
		}
	}
	closeHandle, err := signer.signBoundOpening(c.now(), observation.bound, guardObservationCloseType, c.config.Graph.coordinator, "", 0)
	if err != nil || ctx.Err() != nil || !observation.bound.prepared.live(c.now()) {
		return GuardOpenings{}, walauthority.ErrObservationUnavailable
	}
	return GuardOpenings{Openings: openings, CloseHandle: closeHandle, RenderTarget: observation.render}, nil
}

// SealSigned is used after authenticating the enrolled Guard. It recovers the
// same immutable window on any replica and requires a new native CAS result
// before rechecking the live target and WAL admission.
func (c *GuardCoordinator) SealSigned(ctx context.Context, handle string, verifier *ObservationOpeningVerifier,
	outcomes []ObservationOutcome) (bool, error) {
	if c == nil || ctx == nil || verifier == nil {
		return false, walauthority.ErrObservationInvalid
	}
	journal, ok := c.signedJournal(verifier.trust)
	if !ok {
		return false, walauthority.ErrObservationInvalid
	}
	bound, err := verifier.verifyGuardClose(c.now(), handle)
	if err != nil {
		return false, err
	}
	if bound.window.Partition != c.partition || bound.window.Slot >= c.config.Slots ||
		(bound.Target().RenderTargetDigest != "") != c.config.RenderTarget {
		return false, walauthority.ErrObservationInvalid
	}
	var confirmedSteps []uint16
	for i, step := range c.config.Graph.steps {
		role := step.Verifier.owner.Role
		if role == ReceiptEffectRole || (c.config.RequireProjectionAcceptance && role == ReceiptProjectionRole) {
			confirmedSteps = append(confirmedSteps, uint16(i+1))
		}
	}
	commit := func(ctx context.Context, window walauthority.ObservationWindow, claims []walauthority.ObservationClaim,
		result [sha256.Size]byte) error {
		return journal.SealConfirmedOnce(ctx, window, claims, result, confirmedSteps)
	}
	return c.seal(ctx, bound, outcomes, commit, func(ctx context.Context) bool {
		return journal.CheckObservationEpoch(ctx, bound.window) == nil
	})
}

func (c *GuardCoordinator) signedJournal(trust ObservationOpeningTrust) (guardSignedJournal, bool) {
	graph, installed := trust.Graph, c.config.Graph
	scope := ObservationOpeningScopePin{Address: c.config.Key.Address, ClusterID: c.config.ClusterID, ControllerID: c.config.ControllerID,
		WorkloadTargetID: c.config.Key.TargetID, ComponentID: c.config.ComponentID}
	journal, ok := c.config.Journal.(guardSignedJournal)
	if !ok || !trust.hasPhase(ReceiptGuardPhase) || installed == nil || graph.installationID != installed.installationID ||
		graph.coordinator != installed.coordinator || trust.Issuer == installed.coordinator || graph.digest != installed.digest ||
		trust.Scope != scope || trust.Authority != journal.Authority() {
		return nil, false
	}
	return journal, true
}

func (v *ObservationOpeningVerifier) verifyGuardClose(now time.Time, handle string) (BoundObservation, error) {
	return v.verifyClose(now, handle, ReceiptGuardPhase, guardObservationCloseType)
}

func (v *ObservationOpeningVerifier) verifyClose(now time.Time, handle string, phase ReceiptPhase, kind string) (BoundObservation, error) {
	if v == nil || !v.trust.hasPhase(phase) || v.trust.Issuer == v.trust.Graph.coordinator {
		return BoundObservation{}, walauthority.ErrObservationInvalid
	}
	claims, ok := v.verifyOpeningSignature(handle, kind)
	if !ok || claims.Recipient != v.trust.Graph.coordinator || claims.Role != "" || claims.Step != 0 ||
		claims.Window.DeadlineMS <= 0 || claims.Window.DeadlineMS > jwsv1.MaxSafeEpoch {
		return BoundObservation{}, walauthority.ErrObservationInvalid
	}
	if !now.Before(time.UnixMilli(claims.Window.DeadlineMS)) {
		return BoundObservation{}, walauthority.ErrObservationUnavailable
	}
	bound, err := v.trust.bind(now, claims)
	if err != nil {
		return BoundObservation{}, walauthority.ErrObservationInvalid
	}
	return bound, nil
}

// VerifiedGuardOpenings carries a locally verified view of the exact remote
// window, including all of its separately addressed step openings.
type VerifiedGuardOpenings struct {
	bound  BoundObservation
	steps  []VerifiedObservationOpening
	render *ioriv1.ControllerTarget
}

func (o VerifiedGuardOpenings) Target() ObservationTarget { return o.bound.Target() }

func (o VerifiedGuardOpenings) Deadline() time.Time { return o.bound.window.Deadline }

func (o VerifiedGuardOpenings) Len() int { return len(o.steps) }

// RenderTarget returns the canonical deployment input authenticated by the
// signed window. The target is present on installed scoped Deployment routes.
func (o VerifiedGuardOpenings) RenderTarget() *ioriv1.ControllerTarget {
	return proto.CloneOf(o.render)
}

func (o VerifiedGuardOpenings) Step(step uint16) (VerifiedObservationOpening, bool) {
	if step == 0 || int(step) > len(o.steps) {
		return VerifiedObservationOpening{}, false
	}
	return o.steps[step-1], true
}

// VerifyOutcomes checks the full graph before Guard asks Iori to close it.
func (o VerifiedGuardOpenings) VerifyOutcomes(now time.Time, outcomes []ObservationOutcome) error {
	_, _, err := o.bound.verifySeal(now, outcomes)
	return err
}

// VerifyGuardOpenings binds the remote openings to the verified delivery proof.
func (v *ObservationOpeningVerifier) VerifyGuardOpenings(now time.Time, signed GuardOpenings,
	metadata workloadgrant.VerifiedSignedMetadata) (VerifiedGuardOpenings, error) {
	return v.verifyGuardOpenings(now, signed, guardOperationFromMetadata(metadata))
}

// VerifyGuardOpeningsForRequest binds the remote openings to the operation the
// Guard verified against the original OAuth token and the exact proof digest.
func (v *ObservationOpeningVerifier) VerifyGuardOpeningsForRequest(now time.Time, signed GuardOpenings,
	req workloadgrant.Request, proofDigest string) (VerifiedGuardOpenings, error) {
	return v.verifyGuardOpenings(now, signed, guardOperationFromRequest(req, proofDigest))
}

func (v *ObservationOpeningVerifier) verifyGuardOpenings(now time.Time, signed GuardOpenings,
	operation guardOperation) (VerifiedGuardOpenings, error) {
	if v == nil || !v.trust.hasPhase(ReceiptGuardPhase) || len(signed.Openings) != len(v.trust.Graph.steps) {
		return VerifiedGuardOpenings{}, ErrObservationOpening
	}
	bound, err := v.verifyGuardClose(now, signed.CloseHandle)
	if err != nil {
		return VerifiedGuardOpenings{}, err
	}
	if !bound.matchesOperation(operation) {
		return VerifiedGuardOpenings{}, ErrObservationOpening
	}
	render, err := verifyGuardRenderTarget(bound.Target(), signed.RenderTarget)
	if err != nil {
		return VerifiedGuardOpenings{}, ErrObservationOpening
	}
	graph := v.trust.Graph
	steps := make([]VerifiedObservationOpening, len(signed.Openings))
	for i, compact := range signed.Openings {
		owner := graph.steps[i].Verifier.owner
		step, err := v.Verify(now, compact, owner, uint16(i+1), bound.prepared.selectors[i])
		if err != nil || !bound.sameOpening(step.bound) {
			return VerifiedGuardOpenings{}, ErrObservationOpening
		}
		steps[i] = step
	}
	return VerifiedGuardOpenings{bound: bound, steps: steps, render: render}, nil
}

func verifyGuardRenderTarget(pin ObservationTarget, envelope []byte) (*ioriv1.ControllerTarget, error) {
	if len(envelope) == 0 && pin.RenderTargetDigest == "" {
		return nil, nil
	}
	target, err := guardrender.Verify(envelope, pin.RenderTargetDigest)
	if err != nil {
		return nil, err
	}
	summary, revision := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	scope := pin.Scope
	if address.GetAccountId() != scope.Address.AccountID || address.GetProjectId() != scope.Address.ProjectID ||
		address.GetApplicationId() != scope.Address.ApplicationID || address.GetEnvironmentId() != scope.Address.EnvironmentID ||
		summary.GetGeneration() != scope.AssignmentGeneration || revision.GetRevision() != scope.SpecRevision ||
		revision.GetSpecDigest() != pin.SpecDigest || revision.GetNormalizationVersion() != pin.NormalizationVersion ||
		target.GetProtectedTargetsDigest() != scope.ProtectedTargetsDigest {
		return nil, ErrObservationOpening
	}
	return target, nil
}

func (b BoundObservation) matchesOperation(operation guardOperation) bool {
	scope, graph := b.prepared.scope, b.prepared.graph
	if graph == nil || graph.phase != ReceiptGuardPhase {
		return false
	}
	requestDigest, err := operation.requestDigest()
	return err == nil && scope.RequestDigest == openingMaterialDigest(requestDigest) && scope.ProofDigest == operation.proofDigest &&
		operation.Approval.Scope.InstallationID == graph.installationID && operation.Approval.Job == (workloadgrant.JobProvenance{}) &&
		operation.matchesTarget(scope.Target) && !scope.Deadline.After(operation.deadline) && !scope.OpenedAt.Before(operation.startedAt) &&
		b.window.Partition == guardQuotaPartition(graph.installationID, scope.Target.Scope.Address, scope.Target.ControllerID)
}

// BindsGuardOperation checks that an addressed opening belongs to the exact
// signed proof, attempt and deadline.
func (o VerifiedObservationOpening) BindsGuardOperation(metadata workloadgrant.VerifiedSignedMetadata) bool {
	return o.step != 0 && o.bound.matchesOperation(guardOperationFromMetadata(metadata))
}

func (b BoundObservation) sameOpening(other BoundObservation) bool {
	graph, otherGraph := b.prepared.graph, other.prepared.graph
	return graph != nil && otherGraph != nil && graph.phase == otherGraph.phase && graph.digest == otherGraph.digest &&
		b.window == other.window && b.prepared.scope == other.prepared.scope &&
		slices.Equal(b.prepared.selectors, other.prepared.selectors)
}

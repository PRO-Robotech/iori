// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ProjectionMetadataLifecycle opens the authenticated observation window for
// this exact Deployment query.
type ProjectionMetadataLifecycle interface {
	Begin(context.Context, workloadobservation.ProjectionMetadataQuery) (ProjectionMetadataWindow, error)
}

// ProjectionMetadataWindow is local to one authenticated Projection request.
type ProjectionMetadataWindow interface {
	Deadline() time.Time
	Target() workloadobservation.ObservationTarget
	PlanOpenings() (string, workloadobservation.ProjectionMetadataOpenings)
	ClaimACL(context.Context, workloadobservation.ObservationOutcome) (ProjectionMetadataACLClaim, error)
	Seal(context.Context, workloadobservation.ProjectionMetadataAppliedACL, []workloadobservation.ObservationOutcome) error
}

type ProjectionMetadataACLClaim interface {
	Advance(context.Context, workloadobservation.ProjectionMetadataAppliedACL) (workloadobservation.ObservationOutcome, error)
}

type ProjectionMetadataPlanReader interface {
	ReadProjectionMetadata(context.Context, workloadobservation.ProjectionMetadataQuery, string,
		workloadobservation.ProjectionMetadataOpenings, uint16, []workloadobservation.ObservationOutcome) (*scopedplan.Readback, error)
}

type readOnlyAppliedJournal interface {
	ReadAppliedWithoutLocalFlush(context.Context, ProjectionKey) (Revision, error)
}

type projectionMetadataDependencies struct {
	lifecycle ProjectionMetadataLifecycle
	plans     ProjectionMetadataPlanReader
}

const (
	workloadProjectionBeginMetadata    workloadProjectionStage = "opening-metadata-window"
	workloadProjectionClaimACL         workloadProjectionStage = "reserving-acl-observation"
	workloadProjectionAdvanceMetadata  workloadProjectionStage = "advancing-metadata-window"
	workloadProjectionSealMetadata     workloadProjectionStage = "sealing-metadata-window"
	workloadProjectionReconfirmApplied workloadProjectionStage = "reconfirming-applied"
)

// NewWorkloadReaderWithProjectionMetadata enrolls only this Deployment reader.
// The slot continues to use its independently configured inventory readers.
func NewWorkloadReaderWithProjectionMetadata(slot *WorkloadSlot, applied *Reader, lifecycle ProjectionMetadataLifecycle,
	plans ProjectionMetadataPlanReader,
) (*WorkloadReader, error) {
	reader, err := NewWorkloadReader(slot, applied)
	if err != nil || slot.deploy == nil || lifecycle == nil || plans == nil {
		return nil, ErrProjectionUnavailable
	}
	reader.metadata = &projectionMetadataDependencies{lifecycle: lifecycle, plans: plans}
	return reader, nil
}

func (r *WorkloadReader) readProjectionMetadata(ctx context.Context, q workloadfederation.WorkloadProjectionQuery,
	stage *workloadProjectionStage,
) (projection *workloadfederation.WorkloadProjection, err error) {
	slot, pin := r.slot, r.slot.pin
	if q.Job != (workloadgrant.JobProvenance{}) || q.Scope.NamespaceUID != pin.NamespaceUID ||
		q.Scope.ServiceAccountUID != pin.ServiceAccountUID || q.Scope.ProfileID != pin.ProfileID ||
		q.Scope.ProfileDigest != pin.ProfileDigest || q.VaultAudience != pin.VaultAudience {
		return nil, nil
	}
	query := workloadobservation.ProjectionMetadataQuery{
		Scope: q.Scope, Vault: workloadobservation.ProjectionMetadataVault(q.Vault), FenceTargetID: q.FenceTargetID,
		ProtectedTargetsDigest: q.ProtectedTargetsDigest, FenceInventoryDigest: q.FenceInventoryDigest,
		MaterialDigest: q.MaterialDigest, ACLDigest: q.ACLDigest, VaultAudience: q.VaultAudience,
		ServiceAccountID: q.ServiceAccountID, ClientID: q.ClientID,
	}
	placement, valid := query.TargetScope()
	if !valid {
		return nil, nil
	}
	*stage = workloadProjectionBeginMetadata
	window, err := r.metadata.lifecycle.Begin(ctx, query)
	if err == workloadobservation.ErrProjectionMetadataAbsent && window == nil && ctx.Err() == nil {
		return nil, nil
	}
	if err != nil || window == nil {
		return nil, ErrProjectionUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, window.Deadline())
	defer cancel()
	target := window.Target()
	if ctx.Err() != nil || target.Scope != placement || target.ClusterID != pin.ClusterID ||
		target.ComponentID != pin.ComponentID || target.WorkloadTargetID != pin.TargetID ||
		target.ProfileID != pin.ProfileID || target.ProfileDigest != pin.ProfileDigest {
		return nil, ErrProjectionUnavailable
	}
	*stage = workloadProjectionOpeningSnapshot
	current, opening, err := r.readProjectionMetadataHalf(ctx, window, query, 1, nil)
	if err != nil || current == nil {
		return nil, err
	}

	*stage = workloadProjectionClaimACL
	claim, err := window.ClaimACL(ctx, opening.Outcomes[2])
	if err != nil || claim == nil || ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	*stage = workloadProjectionOpeningAuthority
	if valid, err := slot.active(ctx, current, q); err != nil || !valid {
		return nil, err
	}
	if !r.applied.accepts(ctx, slot.key) {
		return nil, ErrProjectionUnavailable
	}
	// Only the non-flushing journal capability can run before live
	// authorization. Native policy reads wait for the positive decision.
	type appliedHead struct {
		revision Revision
		err      error
	}
	var prefetched chan appliedHead
	var cancelHead context.CancelFunc
	if journal, ok := r.applied.journal.(readOnlyAppliedJournal); ok {
		headCtx, cancel := context.WithCancel(ctx)
		cancelHead = cancel
		defer cancelHead()
		prefetched = make(chan appliedHead, 1)
		go func() {
			head, err := journal.ReadAppliedWithoutLocalFlush(headCtx, slot.key)
			prefetched <- appliedHead{revision: head, err: err}
		}()
	}
	allowed, database, err := slot.authorize(ctx, current)
	if err != nil || !allowed {
		if prefetched != nil {
			cancelHead()
			<-prefetched
		}
		return nil, err
	}
	*stage = workloadProjectionAppliedACL
	head := appliedHead{err: ErrProjectionUnavailable}
	pendingHead := false
	if prefetched != nil {
		select {
		case head = <-prefetched:
		default:
			// Do not wait on a remote flush that the authorized read
			// can advance. Cancel the passive read before starting it.
			cancelHead()
			pendingHead = true
		}
	}
	if head.err != nil {
		head.revision, head.err = r.applied.journal.ReadApplied(ctx, slot.key)
	}
	if pendingHead {
		<-prefetched
	}
	if head.err != nil {
		return nil, head.err
	}
	actual, err := r.applied.readVerifiedFromApplied(ctx, slot.key, current.rules, head.revision)
	if err != nil {
		return nil, err
	}
	applied := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(actual.Number, 10), Digest: actual.Digest}

	*stage = workloadProjectionAdvanceMetadata
	transition, err := claim.Advance(ctx, workloadobservation.ProjectionMetadataAppliedACL(applied))
	if err != nil || ctx.Err() != nil || transition.Claim.Step != workloadobservation.ProjectionMetadataTransitionStep {
		return nil, ErrProjectionUnavailable
	}
	*stage = workloadProjectionClosingSnapshot
	newest, closing, err := r.readProjectionMetadataHalf(ctx, window, query, 5, []workloadobservation.ObservationOutcome{transition})
	if err != nil || !current.same(newest) {
		return nil, err
	}
	if !sameWorkloadPlans(opening.Plan, closing.Plan) {
		return nil, ErrProjectionUnavailable
	}
	completion := workloadobservation.NewProjectionMetadataTiming(ctx)
	defer func() {
		completion.Log(ctx, "Iori projection metadata completion timing", err,
			slog.Bool("returned_projection", projection != nil))
	}()
	*stage = workloadProjectionClosingAuthority
	completion.Enter("closing_authorization")
	allowed, latestDatabase, err := slot.authorize(ctx, newest)
	if err != nil || !allowed {
		return nil, err
	}
	if !slices.Equal(database, latestDatabase) {
		return nil, ErrProjectionUnavailable
	}
	completion.Enter("closing_fence")
	if valid, err := slot.active(ctx, newest, q); err != nil || !valid {
		return nil, err
	}
	*stage = workloadProjectionConfirmApplied
	completion.Enter("pre_seal_journal")
	if err := r.applied.ConfirmAppliedCandidate(ctx, slot.key.InstallationID, slot.key.ProfileDigest, slot.key.SubjectID, applied); err != nil {
		return nil, err
	}
	*stage = workloadProjectionSealMetadata
	completion.Enter("seal")
	outcomes := make([]workloadobservation.ObservationOutcome, 0, 7)
	outcomes = append(outcomes, opening.Outcomes...)
	outcomes = append(outcomes, transition)
	outcomes = append(outcomes, closing.Outcomes...)
	if err := window.Seal(ctx, workloadobservation.ProjectionMetadataAppliedACL(applied), outcomes); err != nil {
		return nil, ErrProjectionUnavailable
	}
	*stage = workloadProjectionReconfirmApplied
	completion.Enter("post_seal_journal")
	if err := r.applied.ConfirmAppliedCandidate(ctx, slot.key.InstallationID, slot.key.ProfileDigest, slot.key.SubjectID, applied); err != nil {
		return nil, err
	}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: applied, Applied: applied}, nil
}

func (r *WorkloadReader) readProjectionMetadataHalf(ctx context.Context, window ProjectionMetadataWindow,
	query workloadobservation.ProjectionMetadataQuery, firstStep uint16, predecessors []workloadobservation.ObservationOutcome,
) (_ *workloadCurrent, _ *scopedplan.Readback, err error) {
	timing := workloadobservation.NewProjectionMetadataTiming(ctx)
	phase := "opening"
	if firstStep == workloadobservation.ProjectionMetadataTransitionStep+1 {
		phase = "closing"
	}
	var planTime, profileTime time.Duration
	var planOutcome, profileOutcome string
	defer func() {
		timing.Log(ctx, "Iori projection metadata half timing", err,
			slog.String("phase", phase),
			slog.String("plan_outcome", planOutcome), slog.Int64("plan_ms", workloadobservation.ProjectionMetadataMilliseconds(planTime)),
			slog.String("profile_outcome", profileOutcome), slog.Int64("profile_ms", workloadobservation.ProjectionMetadataMilliseconds(profileTime)))
	}()
	slot := r.slot
	target := window.Target()
	challenge, signed := window.PlanOpenings()
	var approved *scopedplan.Readback
	var live *effectreadback.WorkloadPlan
	group, read := errgroup.WithContext(ctx)
	group.Go(func() error {
		started := time.Now()
		var err error
		approved, err = r.metadata.plans.ReadProjectionMetadata(read, query, challenge, signed, firstStep, predecessors)
		planTime = time.Since(started)
		planOutcome = workloadobservation.ProjectionMetadataTimingOutcome(read.Err(), err)
		if planOutcome == "ok" && approved == nil {
			planOutcome = "missing"
		}
		return err
	})
	group.Go(func() error {
		started := time.Now()
		var err error
		live, err = slot.deploy.profiles.ReadWorkloadProfile(read, effectreadback.WorkloadProfileQuery{
			InstallationID: slot.key.InstallationID, Scope: target.Scope, Target: store.FenceTarget{Kind: "workloads", TargetID: target.WorkloadTargetID},
			ComponentID: target.ComponentID, ProfileID: target.ProfileID,
		})
		profileTime = time.Since(started)
		profileOutcome = workloadobservation.ProjectionMetadataTimingOutcome(read.Err(), err)
		if profileOutcome == "ok" && live == nil {
			profileOutcome = "missing"
		}
		return err
	})
	if group.Wait() != nil || ctx.Err() != nil {
		return nil, nil, ErrProjectionUnavailable
	}
	if approved == nil || live == nil {
		return nil, nil, nil
	}
	if !sameWorkloadPlans(approved.Plan, live) || live.Scope != target.Scope || len(approved.Outcomes) != 3 {
		return nil, nil, ErrProjectionUnavailable
	}
	for i, outcome := range approved.Outcomes {
		if outcome.Claim.Step != firstStep+uint16(i) {
			return nil, nil, ErrProjectionUnavailable
		}
	}
	current, err := slot.fromPlan(live, "workloads")
	return current, approved, err
}

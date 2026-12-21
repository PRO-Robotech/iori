// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// ScopedWorkloadPhase selects distinct installed owner steps flanking the
// native ACL read of this one claimed Projection leaf.
type ScopedWorkloadPhase uint8

const (
	ScopedWorkloadBeforeACL ScopedWorkloadPhase = iota + 1
	ScopedWorkloadAfterACL
)

// ScopedWorkloadPlanWitness joins the approved Plan and an independent live
// Profile observation of that Plan from the same phase and window.
type ScopedWorkloadPlanWitness struct {
	Plan    *effectreadback.WorkloadPlan
	Profile scopedprofile.Result
}

// ScopedWorkloadWitnessReader is installed on the Projection owner. It must
// invoke the authenticated Plan, Profile and Effect transports from the
// configured graph, verify each typed result and receipt against its exact
// opening, predecessor and phase, and return request-local observations. A
// missing result is a checked absence under current authority. It must return
// an error for an unverifiable read, including loss of admission. These reads
// are performed within each call, with no cached witness or supplied DTO.
type ScopedWorkloadWitnessReader interface {
	ReadScopedWorkloadPlan(context.Context, ScopedWorkloadPhase,
		workloadobservation.VerifiedObservationOpening) (*ScopedWorkloadPlanWitness, error)
	ReadScopedWorkloadFence(context.Context, ScopedWorkloadPhase,
		workloadobservation.VerifiedObservationOpening) (*scopedeffect.Result, error)
}

// ScopedWorkloadAuthority checks live placement and IAM under the installed
// Projection controller's own private credential and exact window/phase. It
// returns false for a checked denial and an error for uncertain admission.
// The caller's workload bearer is outside this interface.
type ScopedWorkloadAuthority interface {
	AuthorizeScopedWorkloadProjection(context.Context, ScopedWorkloadPhase,
		workloadobservation.VerifiedObservationOpening) (bool, error)
}

type ScopedWorkloadConfig struct {
	Slot      WorkloadSlotConfig
	OwnerURI  string
	Applied   *Reader
	Bindings  RuntimeBindingAuthority
	Database  DatabaseBindingAuthority
	Witnesses ScopedWorkloadWitnessReader
	Authority ScopedWorkloadAuthority
}

// ScopedWorkloadReader is the native read-only Projection leaf. Its caller
// authenticates the incoming peer, verifies the exact signed operation and
// opening, and obtains the durable claim before invoking Read.
type ScopedWorkloadReader struct {
	slot      *WorkloadSlot
	applied   *Reader
	owner     workloadobservation.ReceiptOwner
	witnesses ScopedWorkloadWitnessReader
	authority ScopedWorkloadAuthority
}

func NewScopedWorkloadReader(config ScopedWorkloadConfig) (*ScopedWorkloadReader, error) {
	if config.Applied == nil || !jwsv1.ValidID(config.Slot.ControllerID) || !ownerhttp.ValidPeerURI(config.OwnerURI) ||
		!presentScopedReaders(config.Applied.journal, config.Bindings, config.Witnesses, config.Authority) ||
		(config.Applied.observeACL == nil && !presentScopedReaders(config.Applied.native)) ||
		(config.Database != nil && !presentScopedReaders(config.Database)) {
		return nil, ErrProjectionUnavailable
	}
	slot := newWorkloadSlot(config.Applied.config, config.Slot, config.Bindings, config.Database)
	if slot == nil {
		return nil, ErrProjectionUnavailable
	}
	return &ScopedWorkloadReader{slot: slot, applied: config.Applied, owner: workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptProjectionRole, Identity: config.OwnerURI,
	}, witnesses: config.Witnesses, authority: config.Authority}, nil
}

func presentScopedReaders(values ...any) bool {
	for _, value := range values {
		switch v := reflect.ValueOf(value); v.Kind() {
		case reflect.Invalid:
			return false
		case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
			if v.IsNil() {
				return false
			}
		}
	}
	return true
}

// Read brackets the actual OpenBao policy and the WAL-confirmed applied head
// with separate live owner observations, runtime binding checks and exact
// Projection placement authorization. An authenticated absence or mismatch
// returns nil. An unknown decision returns an error.
func (r *ScopedWorkloadReader) Read(ctx context.Context, opening workloadobservation.VerifiedObservationOpening,
	step uint16, operation workloadgrant.VerifiedSignedMetadata,
) (*workloadfederation.WorkloadProjection, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || opening.Owner() != r.owner || !opening.BindsGuardOperation(operation) {
		return nil, ErrProjectionUnavailable
	}
	pin, target, approval := r.slot.pin, opening.Target(), operation.Approval()
	guard := r.slot.config.Endpoint
	guard.KVMount = operation.Endpoint().KVMount
	if guard != operation.Endpoint() || approval.Job != (workloadgrant.JobProvenance{}) ||
		target.Scope.Address != pin.Address || target.WorkloadTargetID != pin.TargetID || target.ClusterID != pin.ClusterID ||
		target.ControllerID != pin.ControllerID || target.ComponentID != pin.ComponentID || target.ProfileID != pin.ProfileID ||
		target.ProfileDigest != pin.ProfileDigest || !approval.Projection.Valid() ||
		approval.Scope.InstallationID != r.slot.key.InstallationID || approval.FenceTargetID != pin.TargetID ||
		approval.ServiceAccountID != pin.ServiceAccountID || approval.ClientID != pin.ClientID {
		return nil, ErrProjectionUnavailable
	}
	read := workloadobservation.GuardReadScope{
		Approval: approval, Endpoint: operation.Endpoint(), Reference: operation.Reference(), Keys: operation.Keys(),
	}
	selector, err := workloadobservation.GuardSelectorDigest(step, r.owner, target, read)
	if err != nil || selector != opening.SelectorDigest() {
		return nil, ErrProjectionUnavailable
	}
	q := workloadfederation.WorkloadProjectionQuery{
		Scope: approval.Scope, Vault: r.slot.config.Endpoint, FenceTargetID: approval.FenceTargetID,
		ProtectedTargetsDigest: approval.ProtectedTargetsDigest, FenceInventoryDigest: approval.FenceInventoryDigest,
		MaterialDigest: approval.Query.MaterialDigest, ACLDigest: approval.ACLDigest, VaultAudience: approval.VaultAudience,
		ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID,
	}
	key := workloadfence.Key{InstallationID: r.slot.key.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	selection, err := scopedeffect.SelectionFor(key, target)
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	return r.read(ctx, opening, q, selection, approval.ProfileTokenAudience, approval.Projection)
}

func (r *ScopedWorkloadReader) read(ctx context.Context, opening workloadobservation.VerifiedObservationOpening,
	q workloadfederation.WorkloadProjectionQuery, selection scopedeffect.Selection, profileAudience string,
	expected vaultgrant.AppliedProjection,
) (*workloadfederation.WorkloadProjection, error) {
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if allowed, err := r.authorize(ctx, ScopedWorkloadBeforeACL, opening); err != nil || !allowed {
		return nil, err
	}
	plan, before, err := r.readPlan(ctx, ScopedWorkloadBeforeACL, opening, q, selection, profileAudience)
	if err != nil || before == nil {
		return nil, err
	}
	fence, err := r.readFence(ctx, ScopedWorkloadBeforeACL, opening, q, selection)
	if err != nil || fence == nil {
		return nil, err
	}
	key := r.slot.key
	if !r.applied.accepts(ctx, key) {
		return nil, ErrProjectionUnavailable
	}
	prefetched := r.applied.prefetchAppliedHead(ctx, key)
	defer prefetched.stop()
	allowed, database, err := r.slot.authorize(ctx, before)
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if err != nil || !allowed {
		return nil, err
	}
	database = slices.Clone(database)
	head, err := prefetched.readAuthorized(ctx)
	if err != nil {
		return nil, err
	}
	actual, err := r.applied.readVerifiedFromApplied(ctx, key, before.rules, head)
	if err != nil {
		return nil, err
	}
	saved, after, err := r.readPlan(ctx, ScopedWorkloadAfterACL, opening, q, selection, profileAudience)
	if err != nil || after == nil {
		return nil, err
	}
	if !reflect.DeepEqual(plan, saved) || !before.same(after) {
		return nil, nil
	}
	allowed, latestDatabase, err := r.slot.authorize(ctx, after)
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if err != nil || !allowed {
		return nil, err
	}
	if !slices.Equal(database, latestDatabase) {
		return nil, ErrProjectionUnavailable
	}
	latestFence, err := r.readFence(ctx, ScopedWorkloadAfterACL, opening, q, selection)
	if err != nil || latestFence == nil {
		return nil, err
	}
	if latestFence.InventoryDigest != fence.InventoryDigest || !latestFence.InstalledAt.Equal(fence.InstalledAt) {
		return nil, nil
	}
	if allowed, err := r.authorize(ctx, ScopedWorkloadAfterACL, opening); err != nil || !allowed {
		return nil, err
	}
	applied := vaultgrant.AppliedProjection{Revision: strconv.FormatInt(actual.Number, 10), Digest: actual.Digest}
	if err := r.applied.ConfirmAppliedCandidate(ctx, key.InstallationID, key.ProfileDigest, key.SubjectID, applied); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if applied != expected {
		return nil, nil
	}
	return &workloadfederation.WorkloadProjection{Query: q, Expected: expected, Applied: applied}, nil
}

func (r *ScopedWorkloadReader) readPlan(ctx context.Context, phase ScopedWorkloadPhase, opening workloadobservation.VerifiedObservationOpening,
	q workloadfederation.WorkloadProjectionQuery, selection scopedeffect.Selection, profileAudience string,
) (*effectreadback.WorkloadPlan, *workloadCurrent, error) {
	started := time.Now()
	result, err := r.witnesses.ReadScopedWorkloadPlan(ctx, phase, opening)
	if ctx.Err() != nil {
		return nil, nil, ErrProjectionUnavailable
	}
	if err != nil || result == nil {
		return nil, nil, err
	}
	now := time.Now()
	profile, plan := result.Profile, result.Plan
	identity := scopedprofile.Identity{ClusterID: selection.ClusterID, AccountID: selection.AccountID, ApplicationID: selection.ApplicationID,
		NamespaceUID: q.Scope.NamespaceUID, ServiceAccountUID: q.Scope.ServiceAccountUID}
	if _, err := profile.Digest(); err != nil || profile.Identity != identity || !measuredIn(profile.MeasuredAt, started, now) {
		return nil, nil, ErrProjectionUnavailable
	}
	if !profile.Matches {
		return nil, nil, nil
	}
	if plan == nil || !jwsv1.ValidID(plan.SnapshotID) || plan.MeasuredAt.IsZero() || plan.ReadAt.Before(plan.MeasuredAt) ||
		!measuredIn(plan.ReadAt, started, profile.MeasuredAt) || plan.DirectDelivery == nil ||
		plan.DirectDelivery.SubjectTokenAudience != profileAudience {
		return nil, nil, ErrProjectionUnavailable
	}
	current, err := r.slot.fromPlan(plan, "workloads")
	if err != nil {
		return nil, nil, err
	}
	want := workloadfederation.WorkloadProjectionQuery{Scope: current.scope, Vault: r.slot.config.Endpoint,
		FenceTargetID: current.target.TargetID, ProtectedTargetsDigest: current.placement.ProtectedTargetsDigest,
		FenceInventoryDigest: q.FenceInventoryDigest, MaterialDigest: current.material, ACLDigest: current.acl,
		VaultAudience: r.slot.pin.VaultAudience, ServiceAccountID: r.slot.pin.ServiceAccountID, ClientID: r.slot.pin.ClientID}
	if q != want || q.Scope.AssignmentGeneration != selection.Generation || q.Scope.Revision != selection.Revision ||
		q.ProtectedTargetsDigest != selection.TargetsDigest {
		return nil, nil, nil
	}
	// Freeze the complete approved plan before the next owner calls. Only
	// clocks describing its observation may differ on the closing read.
	saved, direct := *plan, *plan.DirectDelivery
	saved.Bindings, saved.Render = slices.Clone(plan.Bindings), slices.Clone(plan.Render)
	saved.DirectDelivery = &direct
	saved.MeasuredAt, saved.ReadAt = time.Time{}, time.Time{}
	return &saved, current, nil
}

func (r *ScopedWorkloadReader) readFence(ctx context.Context, phase ScopedWorkloadPhase, opening workloadobservation.VerifiedObservationOpening,
	q workloadfederation.WorkloadProjectionQuery, selection scopedeffect.Selection,
) (*scopedeffect.Result, error) {
	started := time.Now()
	fence, err := r.witnesses.ReadScopedWorkloadFence(ctx, phase, opening)
	if ctx.Err() != nil {
		return nil, ErrProjectionUnavailable
	}
	if err != nil || fence == nil {
		return nil, err
	}
	if _, err := fence.Digest(); err != nil || fence.Selection != selection || !measuredIn(fence.MeasuredAt, started, fence.ReadAt) ||
		fence.ReadAt.After(time.Now()) {
		return nil, ErrProjectionUnavailable
	}
	if fence.InventoryDigest != q.FenceInventoryDigest {
		return nil, nil
	}
	checked := *fence
	return &checked, nil
}

func (r *ScopedWorkloadReader) authorize(ctx context.Context, phase ScopedWorkloadPhase,
	opening workloadobservation.VerifiedObservationOpening,
) (bool, error) {
	allowed, err := r.authority.AuthorizeScopedWorkloadProjection(ctx, phase, opening)
	if ctx.Err() != nil {
		return false, ErrProjectionUnavailable
	}
	return allowed, err
}

func measuredIn(at, started, completed time.Time) bool {
	return !at.Before(started) && !at.After(completed)
}

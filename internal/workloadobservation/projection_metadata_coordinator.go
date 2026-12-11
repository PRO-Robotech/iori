// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ErrProjectionMetadataAbsent identifies a verified negative at the opening target read.
var ErrProjectionMetadataAbsent = errors.New("projection metadata target is missing or does not match")

// ProjectionMetadataJournal maintains each read-only window and the single
// transition across its independently measured applied ACL.
type ProjectionMetadataJournal interface {
	GuardObservationJournal
	ObservationConfirmationJournal
	ObservationAcceptanceJournal
	observationAcceptedPredecessorJournal
	observationAcceptedResultJournal
	guardSignedJournal
	AcceptObservationResult(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim, [sha256.Size]byte) error
	SealConfirmedWithObservationResultOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim,
		[sha256.Size]byte, []uint16, uint16, [sha256.Size]byte) error
}

var _ ProjectionMetadataJournal = (*walauthority.EtcdObservationJournal)(nil)

// ProjectionMetadataRequest describes an authenticated request already checked
// by the enrolled Projection ingress. Digest covers the complete canonical
// request, including its original challenge, projection and mounted identity.
// The coordinator compares the expected placement with the freshly read target.
type ProjectionMetadataRequest struct {
	Digest   string
	Query    ProjectionMetadataQuery
	Deadline time.Time
}

// ProjectionMetadataCoordinatorConfig pins the controller, Workload target,
// and the selector derivation for one installed Deployment metadata route.
type ProjectionMetadataCoordinatorConfig struct {
	Pin                      ObservationOpeningScopePin
	ProfileID, ProfileDigest string
	Slots                    uint8
	Targets                  controllertarget.TargetReader
	Journal                  ProjectionMetadataJournal
	Graph                    *ObservationGraph
	Selectors                func(ObservationTarget, ProjectionMetadataRequest) ([]string, error)
	// ConfirmSealedTarget performs the fresh exact-basis admission through the
	// enrolled Projection profile for the single winner of the seal CAS.
	ConfirmSealedTarget func(context.Context, ObservationTarget) error
}

type ProjectionMetadataCoordinator struct {
	config    ProjectionMetadataCoordinatorConfig
	partition [sha256.Size]byte
	now       func() time.Time
}

func NewProjectionMetadataCoordinator(config ProjectionMetadataCoordinatorConfig) (*ProjectionMetadataCoordinator, error) {
	pin := config.Pin
	address := pin.Address
	if !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(pin.ClusterID) || !jwsv1.ValidID(pin.ControllerID) || !jwsv1.ValidID(pin.WorkloadTargetID) ||
		!jwsv1.ValidID(pin.ComponentID) || !jwsv1.ValidID(config.ProfileID) || !workloaddelivery.ValidMaterialDigest(config.ProfileDigest) ||
		config.Slots == 0 || config.Slots > walauthority.MaxObservationSlots || config.Targets == nil || config.Journal == nil ||
		config.Graph == nil || config.Graph.phase != ReceiptProjectionMetadataPhase || config.Selectors == nil ||
		config.ConfirmSealedTarget == nil {
		return nil, walauthority.ErrObservationInvalid
	}
	controller, account := config.Targets.BoundController()
	if controller != pin.ControllerID || account != address.AccountID || config.Journal.Authority() == ([sha256.Size]byte{}) {
		return nil, walauthority.ErrObservationInvalid
	}
	return &ProjectionMetadataCoordinator{config: config, now: time.Now,
		partition: guardQuotaPartition(config.Graph.installationID, pin.Address, controller)}, nil
}

// ProjectionMetadataProofDigest separates an authenticated Deployment
// metadata request from a proof that authorizes reading a specific Vault key.
// The original request digest remains a separate field in every signed opening.
func ProjectionMetadataProofDigest(requestDigest string) string {
	if !workloaddelivery.ValidMaterialDigest(requestDigest) {
		return ""
	}
	return openingMaterialDigest(sha256.Sum256([]byte("iori-projection-metadata-proof/v1\x00" + requestDigest)))
}

// BeginSigned is invoked only by the installed, separately authenticated
// Projection lifecycle. It charges the opening GetTarget before asking the
// journal to allocate one short window in the shared controller partition.
func (c *ProjectionMetadataCoordinator) BeginSigned(ctx context.Context, request ProjectionMetadataRequest,
	signer *ObservationOpeningSigner, recheck func(context.Context) error) (ProjectionMetadataOpenings, error) {
	if c == nil || ctx == nil || signer == nil || recheck == nil || !c.matchesTrust(signer.trust) || !validReceiptTime(request.Deadline) {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationInvalid
	}
	query, pin := request.Query, c.config.Pin
	placement, valid := query.TargetScope()
	if !valid || placement.Address != pin.Address || query.Scope.InstallationID != c.config.Graph.installationID ||
		query.Scope.ClusterID != pin.ClusterID || query.Scope.ComponentID != pin.ComponentID || query.FenceTargetID != pin.WorkloadTargetID ||
		query.Scope.ProfileID != c.config.ProfileID || query.Scope.ProfileDigest != c.config.ProfileDigest {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationInvalid
	}
	proof := ProjectionMetadataProofDigest(request.Digest)
	now := c.now()
	if proof == "" || !now.Before(request.Deadline) || request.Deadline.Sub(now.Truncate(time.Millisecond)) > vaultkv.MaxOperationTime {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, request.Deadline)
	defer cancel()
	deadline, _ := ctx.Deadline()
	deadline = deadline.Truncate(time.Millisecond)
	epoch, err := c.config.Journal.ReadEpoch(ctx)
	if err != nil || ctx.Err() != nil {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationUnavailable
	}
	target, err := c.readTarget(ctx, true)
	if err != nil {
		if err == ErrProjectionMetadataAbsent {
			if err := recheck(ctx); err != nil {
				return ProjectionMetadataOpenings{}, err
			}
			if ctx.Err() != nil {
				return ProjectionMetadataOpenings{}, walauthority.ErrObservationUnavailable
			}
		}
		return ProjectionMetadataOpenings{}, err
	}
	if target.Scope != placement {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationConflict
	}
	if err := recheck(ctx); err != nil {
		return ProjectionMetadataOpenings{}, err
	}
	selectors, err := c.config.Selectors(target, request)
	if err != nil || ctx.Err() != nil {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationUnavailable
	}
	now = c.now()
	scope := ObservationScope{Target: target, ProofDigest: proof, RequestDigest: request.Digest,
		OpenedAt: now.Truncate(time.Millisecond), Deadline: deadline}
	opening, err := c.open(ctx, now, scope, epoch, selectors)
	if err != nil {
		return ProjectionMetadataOpenings{}, err
	}
	signed, err := signer.SignProjectionMetadataOpenings(c.now(), opening)
	if err != nil || ctx.Err() != nil {
		return ProjectionMetadataOpenings{}, walauthority.ErrObservationUnavailable
	}
	return signed, nil
}

func (c *ProjectionMetadataCoordinator) open(ctx context.Context, now time.Time, scope ObservationScope,
	epoch walauthority.ObservationEpoch, selectors []string) (BoundObservation, error) {
	prepared := make([]PreparedObservation, c.config.Slots)
	openings := make([]walauthority.ObservationOpening, 0, c.config.Slots)
	key := sha256.Sum256([]byte(scope.RequestDigest))
	first := key[0] % c.config.Slots
	for offset := range c.config.Slots {
		slot := (first + offset) % c.config.Slots
		candidate, err := c.config.Graph.Prepare(now, scope, c.partition, slot, selectors)
		if err != nil {
			return BoundObservation{}, err
		}
		prepared[slot] = candidate
		openings = append(openings, candidate.JournalOpening())
	}
	window, err := c.config.Journal.BeginAny(ctx, openings, epoch)
	if err != nil {
		return BoundObservation{}, err
	}
	if ctx.Err() != nil {
		return BoundObservation{}, walauthority.ErrObservationUnavailable
	}
	if window.Slot >= c.config.Slots {
		return BoundObservation{}, walauthority.ErrObservationInvalid
	}
	return prepared[window.Slot].BindAuthenticatedWindow(c.now(), window)
}

// AdvanceAcrossACL reserves exactly one closing target check for the applied
// ACL step. A signed ACL receipt alone cannot open the second Plan bracket.
// It becomes an accepted predecessor only after the charged read and epoch
// check complete. Each call requires fresh private ingress authentication.
func (c *ProjectionMetadataCoordinator) AdvanceAcrossACL(ctx context.Context,
	requestDigest, signedOpening, signedReservation, selector string, outcome ObservationOutcome,
	verifier *ObservationOpeningVerifier, recheck func(context.Context) error) error {
	if c == nil || ctx == nil || verifier == nil || recheck == nil || !c.matchesTrust(verifier.trust) {
		return walauthority.ErrObservationInvalid
	}
	now := c.now()
	owner := c.config.Graph.steps[ProjectionMetadataTransitionStep-1].Verifier.owner
	opening, err := verifier.VerifyProjectionMetadata(now, signedOpening, owner, ProjectionMetadataTransitionStep, selector)
	if err != nil || !c.matchesWindow(opening.bound, requestDigest) {
		return walauthority.ErrObservationInvalid
	}
	reserved, err := verifier.VerifyProjectionMetadataReservation(now, signedReservation, opening)
	if err != nil || reserved.Claim != outcome.Claim {
		return walauthority.ErrObservationInvalid
	}
	result, err := opening.verifyOutcomeDigest(now, outcome)
	if err != nil {
		return walauthority.ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	window := opening.bound.window
	journal := c.config.Journal
	if err := journal.Confirm(ctx, window, reserved.Claim); err != nil {
		return err
	}
	target, err := c.readTarget(ctx, false)
	if err != nil {
		return err
	}
	if target != opening.Target() {
		return walauthority.ErrObservationConflict
	}
	if journal.CheckObservationEpoch(ctx, window) != nil || ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	if err := recheck(ctx); err != nil {
		return err
	}
	if err := journal.AcceptObservationResult(ctx, window, reserved.Claim, result); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	return nil
}

// SealSigned requires the ordered countersigned owner results and the five
// durable acceptances. The caller rechecks the applied ACL head before using
// the result. The second quota-charged target check belongs to step four.
func (c *ProjectionMetadataCoordinator) SealSigned(ctx context.Context, requestDigest, handle string,
	verifier *ObservationOpeningVerifier, outcomes []ObservationOutcome, recheck func(context.Context) error) (err error) {
	if c == nil || ctx == nil || verifier == nil || recheck == nil || !c.matchesTrust(verifier.trust) {
		return walauthority.ErrObservationInvalid
	}
	bound, err := verifier.verifyProjectionMetadataClose(c.now(), handle)
	if err != nil {
		return err
	}
	if !c.matchesWindow(bound, requestDigest) {
		return walauthority.ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, bound.window.Deadline)
	defer cancel()
	started := time.Now()
	diagnostic := projectionMetadataSealDiagnostic{
		started: started, stageStarted: started, stage: projectionSealPreEpoch, cas: projectionSealCASNotInvoked,
	}
	defer func() { diagnostic.logFailure(ctx, err) }()
	journal := c.config.Journal
	if ctx.Err() != nil || journal.CheckObservationEpoch(ctx, bound.window) != nil {
		return walauthority.ErrObservationUnavailable
	}
	diagnostic.enter(projectionSealVerifyOutcomes)
	transition, result, err := bound.projectionMetadataTransitionOutcome(c.now(), outcomes)
	if err != nil {
		return err
	}
	commit := func(ctx context.Context, window walauthority.ObservationWindow, claims []walauthority.ObservationClaim,
		sealedResult [sha256.Size]byte) error {
		diagnostic.enter(projectionSealCAS)
		diagnostic.cas = projectionSealCASUnconfirmed
		err := journal.SealConfirmedWithObservationResultOnce(ctx, window, claims, sealedResult, projectionMetadataAcceptedSteps(),
			transition.Step, result)
		if err == nil {
			diagnostic.cas = projectionSealCASAcknowledged
		}
		return err
	}
	sealed, err := bound.sealOnce(ctx, commit, c.now(), c.config.Graph.coordinator, outcomes)
	if err != nil {
		return err
	}
	diagnostic.enter(projectionSealCurrentTarget)
	if ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	if err := c.config.ConfirmSealedTarget(ctx, bound.Target()); err != nil {
		return err
	}
	diagnostic.enter(projectionSealProfile)
	if err := recheck(ctx); err != nil {
		return err
	}
	diagnostic.enter(projectionSealPostEpoch)
	if journal.CheckObservationEpoch(ctx, bound.window) != nil || ctx.Err() != nil || !sealed.MatchesTarget(c.now(), bound.Target()) {
		return walauthority.ErrObservationUnavailable
	}
	return nil
}

func (c *ProjectionMetadataCoordinator) readTarget(ctx context.Context, allowAbsence bool) (ObservationTarget, error) {
	target, err := c.config.Targets.GetTarget(ctx, c.config.Pin.Address.EnvironmentID)
	if ctx.Err() == nil && status.Code(err) == codes.ResourceExhausted {
		return ObservationTarget{}, err
	}
	if err != nil || ctx.Err() != nil {
		return ObservationTarget{}, walauthority.ErrObservationUnavailable
	}
	if allowAbsence && projectionMetadataTargetAbsent(target, c.config.Pin) {
		return ObservationTarget{}, ErrProjectionMetadataAbsent
	}
	pin, _, ok := pinObservationTarget(target, c.config.Pin, c.config.ProfileID, c.config.ProfileDigest, false)
	if !ok {
		return ObservationTarget{}, walauthority.ErrObservationUnavailable
	}
	return pin, nil
}

// Match the verified absence cases of the stock Deployment target read.
func projectionMetadataTargetAbsent(target *ioriv1.ControllerTarget, pin ObservationOpeningScopePin) bool {
	summary := target.GetTarget()
	addr := summary.GetAddress()
	mode, state := summary.GetMode(), target.GetPlanState()
	address := pin.Address
	if addr.GetAccountId() != address.AccountID || addr.GetProjectId() != address.ProjectID ||
		addr.GetApplicationId() != address.ApplicationID || addr.GetEnvironmentId() != address.EnvironmentID ||
		summary.GetGeneration() < 1 || (mode != "active" && mode != "pending_barrier") ||
		(state != "usable" && state != "outdated") {
		return false
	}
	targets := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		targets = append(targets, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	canonical, digest, ok := store.CanonicalFenceTargets(targets)
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Equal(canonical, targets) {
		return false
	}
	want := store.FenceTarget{Kind: "workloads", TargetID: pin.WorkloadTargetID}
	return mode == "pending_barrier" || state == "outdated" || !slices.Contains(targets, want) ||
		(summary.Revision == nil && target.GetCurrent() == nil)
}

func (c *ProjectionMetadataCoordinator) matchesTrust(trust ObservationOpeningTrust) bool {
	graph, installed := trust.Graph, c.config.Graph
	return graph != nil && graph.phase == ReceiptProjectionMetadataPhase && graph.installationID == installed.installationID &&
		graph.coordinator == installed.coordinator && graph.digest == installed.digest && trust.Issuer != graph.coordinator &&
		trust.Scope == c.config.Pin && trust.Authority == c.config.Journal.Authority()
}

func (c *ProjectionMetadataCoordinator) matchesWindow(bound BoundObservation, requestDigest string) bool {
	target := bound.Target()
	scope := bound.prepared.scope
	return scope.RequestDigest == requestDigest && scope.ProofDigest == ProjectionMetadataProofDigest(requestDigest) &&
		bound.window.Partition == c.partition && bound.window.Slot < c.config.Slots && target.RenderTargetDigest == "" &&
		target.ProfileID == c.config.ProfileID && target.ProfileDigest == c.config.ProfileDigest
}

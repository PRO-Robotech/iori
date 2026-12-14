// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/guardrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type GuardObservationJournal interface {
	ObservationClaimJournal
	ReadEpoch(context.Context) (walauthority.ObservationEpoch, error)
	BeginAny(context.Context, []walauthority.ObservationOpening, walauthority.ObservationEpoch) (walauthority.ObservationWindow, error)
}

var _ GuardObservationJournal = (*walauthority.EtcdObservationJournal)(nil)

// GuardReadScope contains the verified metadata for the installed step selectors.
type GuardReadScope struct {
	Approval  workloadgrant.Approval
	Endpoint  vaultkv.Endpoint
	Reference workloaddelivery.Reference
	Keys      []string
}

type guardOperation struct {
	GuardReadScope
	attemptID, proofDigest string
	startedAt, deadline    time.Time
}

func guardOperationFromRequest(req workloadgrant.Request, proofDigest string) guardOperation {
	return guardOperation{
		GuardReadScope: GuardReadScope{Approval: req.Approval, Endpoint: req.Endpoint, Reference: req.Reference, Keys: slices.Clone(req.Keys)},
		attemptID:      req.AttemptID, proofDigest: proofDigest, startedAt: req.StartedAt, deadline: req.Deadline,
	}
}

func guardOperationFromMetadata(metadata workloadgrant.VerifiedSignedMetadata) guardOperation {
	return guardOperation{
		GuardReadScope: GuardReadScope{Approval: metadata.Approval(), Endpoint: metadata.Endpoint(),
			Reference: metadata.Reference(), Keys: metadata.Keys()},
		attemptID: metadata.AttemptID(), proofDigest: metadata.ProofDigest(),
		startedAt: metadata.StartedAt(), deadline: metadata.Deadline(),
	}
}

func (o guardOperation) matchesTarget(target ObservationTarget) bool {
	scope := o.Approval.Scope
	return scope.ClusterID == target.ClusterID &&
		scope.AccountID == target.Scope.Address.AccountID && scope.ProjectID == target.Scope.Address.ProjectID &&
		scope.ApplicationID == target.Scope.Address.ApplicationID && scope.EnvironmentID == target.Scope.Address.EnvironmentID &&
		scope.ComponentID == target.ComponentID && o.Approval.FenceTargetID == target.WorkloadTargetID &&
		scope.AssignmentGeneration == strconv.FormatInt(target.Scope.AssignmentGeneration, 10) &&
		scope.Revision == strconv.FormatInt(target.Scope.SpecRevision, 10) &&
		o.Approval.ProtectedTargetsDigest == target.Scope.ProtectedTargetsDigest &&
		scope.ProfileID == target.ProfileID && scope.ProfileDigest == target.ProfileDigest
}

type GuardCoordinatorConfig struct {
	Key                                  workloadfence.Key
	ClusterID, ComponentID, ControllerID string
	Endpoint                             vaultkv.Endpoint
	Slots                                uint8
	Targets                              controllertarget.TargetReader
	Journal                              GuardObservationJournal
	Graph                                *ObservationGraph
	RenderTarget                         bool
	RequireProjectionAcceptance          bool
	Selectors                            func(ObservationTarget, GuardReadScope) ([]string, error)
}

type GuardCoordinator struct {
	config    GuardCoordinatorConfig
	partition [sha256.Size]byte
	now       func() time.Time
}

func NewGuardCoordinator(config GuardCoordinatorConfig) (*GuardCoordinator, error) {
	key := config.Key
	address := key.Address
	if !jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) || !jwsv1.ValidID(key.TargetID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(config.ClusterID) || !jwsv1.ValidID(config.ComponentID) || !jwsv1.ValidID(config.ControllerID) ||
		config.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || config.Endpoint.Validate() != nil ||
		config.Slots == 0 || config.Slots > walauthority.MaxObservationSlots ||
		config.Targets == nil || config.Journal == nil || config.Graph == nil ||
		config.Graph.phase != ReceiptGuardPhase || config.Graph.installationID != key.InstallationID || config.Selectors == nil {
		return nil, walauthority.ErrObservationInvalid
	}
	controller, account := config.Targets.BoundController()
	if controller != config.ControllerID || account != address.AccountID {
		return nil, walauthority.ErrObservationInvalid
	}
	// Environments and guard mounts share the controller quota partition.
	partition := guardQuotaPartition(key.InstallationID, address, controller)
	return &GuardCoordinator{config: config, partition: partition, now: time.Now}, nil
}

func guardQuotaPartition(installation string, address store.Address, controller string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.Join([]string{"iori-guard-quota/v1", installation,
		address.AccountID, address.ProjectID, "service_account:" + controller}, "\x00")))
}

type GuardObservation struct {
	coordinator *GuardCoordinator
	epoch       walauthority.ObservationEpoch
	bound       BoundObservation
	target      *ioriv1.ControllerTarget
	render      []byte
}

func (o GuardObservation) Bound() BoundObservation { return o.bound }

func (o GuardObservation) Target() *ioriv1.ControllerTarget { return proto.CloneOf(o.target) }

// Begin takes the original proof digest from the guard verifier, samples the
// WAL epoch and charges the ordinary target RPC before opening the journal.
func (c *GuardCoordinator) Begin(ctx context.Context, req workloadgrant.Request, proofDigest string) (GuardObservation, error) {
	return c.begin(ctx, guardOperationFromRequest(req, proofDigest), false)
}

func (c *GuardCoordinator) begin(ctx context.Context, operation guardOperation, pinApproval bool) (GuardObservation, error) {
	if c == nil || ctx == nil || !c.admits(operation) {
		return GuardObservation{}, walauthority.ErrObservationInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, operation.deadline)
	defer cancel()
	deadline, _ := ctx.Deadline()
	deadline = deadline.Truncate(time.Millisecond)
	epoch, err := c.config.Journal.ReadEpoch(ctx)
	if err != nil || ctx.Err() != nil {
		return GuardObservation{}, walauthority.ErrObservationUnavailable
	}
	target, err := c.config.Targets.GetTarget(ctx, c.config.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return GuardObservation{}, walauthority.ErrObservationUnavailable
	}
	// The Plan owner selects its live profile independently of this proof pin.
	pin, render, ok := c.pinTarget(target, operation.Approval.Scope.ProfileID, operation.Approval.Scope.ProfileDigest)
	if !ok {
		return GuardObservation{}, walauthority.ErrObservationUnavailable
	}
	if pinApproval && !operation.matchesTarget(pin) {
		return GuardObservation{}, walauthority.ErrObservationInvalid
	}
	requestDigest, err := operation.requestDigest()
	if err != nil {
		return GuardObservation{}, walauthority.ErrObservationInvalid
	}
	selectors, err := c.config.Selectors(pin, operation.GuardReadScope)
	if err != nil || ctx.Err() != nil {
		return GuardObservation{}, walauthority.ErrObservationUnavailable
	}
	now := c.now()
	scope := ObservationScope{Target: pin, ProofDigest: operation.proofDigest, RequestDigest: openingMaterialDigest(requestDigest),
		OpenedAt: now.Truncate(time.Millisecond), Deadline: deadline}
	prepared := make([]PreparedObservation, c.config.Slots)
	openings := make([]walauthority.ObservationOpening, 0, c.config.Slots)
	first := requestDigest[0] % c.config.Slots
	for offset := range c.config.Slots {
		slot := (first + offset) % c.config.Slots
		candidate, err := c.config.Graph.Prepare(now, scope, c.partition, slot, selectors)
		if err != nil {
			return GuardObservation{}, err
		}
		prepared[slot] = candidate
		openings = append(openings, candidate.JournalOpening())
	}
	window, err := c.config.Journal.BeginAny(ctx, openings, epoch)
	if err != nil {
		return GuardObservation{}, err
	}
	if ctx.Err() != nil {
		return GuardObservation{}, walauthority.ErrObservationUnavailable
	}
	if window.Slot >= c.config.Slots {
		return GuardObservation{}, walauthority.ErrObservationInvalid
	}
	bound, err := prepared[window.Slot].BindAuthenticatedWindow(c.now(), window)
	if err != nil {
		return GuardObservation{}, err
	}
	return GuardObservation{coordinator: c, epoch: epoch, bound: bound, target: proto.CloneOf(target), render: render}, nil
}

// SealAndCheckTarget validates the ordered receipts and charges the closing
// target RPC only for the CAS winner. The installed driver must also check the
// contents of each owner result before the guard can consume its proof.
func (c *GuardCoordinator) SealAndCheckTarget(ctx context.Context, observation GuardObservation, outcomes []ObservationOutcome) (bool, error) {
	if c == nil || ctx == nil || observation.coordinator != c {
		return false, walauthority.ErrObservationInvalid
	}
	return c.seal(ctx, observation.bound, outcomes, observationJournalSealCommit(c.config.Journal), func(ctx context.Context) bool {
		epoch, err := c.config.Journal.ReadEpoch(ctx)
		return err == nil && epoch == observation.epoch
	})
}

func (c *GuardCoordinator) seal(ctx context.Context, bound BoundObservation, outcomes []ObservationOutcome,
	commit observationSealCommit, checkEpoch func(context.Context) bool) (bool, error) {
	ctx, cancel := context.WithDeadline(ctx, bound.prepared.scope.Deadline)
	defer cancel()
	if ctx.Err() != nil {
		return false, walauthority.ErrObservationUnavailable
	}
	sealed, err := bound.sealOnce(ctx, commit, c.now(), c.config.Graph.coordinator, outcomes)
	if err != nil {
		return false, err
	}
	if ctx.Err() != nil {
		return false, walauthority.ErrObservationUnavailable
	}
	target, err := c.config.Targets.GetTarget(ctx, c.config.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return false, walauthority.ErrObservationUnavailable
	}
	opened := bound.Target()
	current, _, ok := c.pinTarget(target, opened.ProfileID, opened.ProfileDigest)
	if !ok || current != opened {
		return false, nil
	}
	if !checkEpoch(ctx) || ctx.Err() != nil || !sealed.MatchesTarget(c.now(), current) {
		return false, walauthority.ErrObservationUnavailable
	}
	return true, nil
}

func (c *GuardCoordinator) admits(operation guardOperation) bool {
	key, scope := c.config.Key, operation.Approval.Scope
	address := key.Address
	now := c.now()
	return operation.Approval.Job == (workloadgrant.JobProvenance{}) &&
		scope.Valid() && scope.InstallationID == key.InstallationID && scope.ClusterID == c.config.ClusterID &&
		scope.AccountID == address.AccountID && scope.ProjectID == address.ProjectID &&
		scope.ApplicationID == address.ApplicationID && scope.EnvironmentID == address.EnvironmentID &&
		scope.ComponentID == c.config.ComponentID && operation.Approval.FenceTargetID == key.TargetID &&
		scope.VaultNamespace == c.config.Endpoint.Namespace &&
		operation.Endpoint == c.config.Endpoint && operation.Reference.Valid() &&
		strings.HasPrefix(operation.Reference.Path, operation.Endpoint.KVMount+"/data/") &&
		jwsv1.ValidJTI(operation.attemptID) && workloaddelivery.ValidMaterialDigest(operation.proofDigest) &&
		validReceiptTime(operation.startedAt) && validReceiptTime(operation.deadline) && !now.Before(operation.startedAt) &&
		now.Before(operation.deadline) && operation.deadline.Sub(operation.startedAt) <= vaultkv.MaxOperationTime
}

func (o guardOperation) requestDigest() ([sha256.Size]byte, error) {
	wire, err := json.Marshal(struct {
		Read                    GuardReadScope
		Attempt                 string
		StartedAtMS, DeadlineMS int64
	}{o.GuardReadScope, o.attemptID, o.startedAt.UnixMilli(), o.deadline.UnixMilli()})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte("iori-guard-observation-request/v1\x00"), wire...)), nil
}

func (c *GuardCoordinator) pinTarget(target *ioriv1.ControllerTarget, profileID, profileDigest string) (ObservationTarget, []byte, bool) {
	key := c.config.Key
	return pinObservationTarget(target, ObservationOpeningScopePin{
		Address: key.Address, ClusterID: c.config.ClusterID, ControllerID: c.config.ControllerID,
		WorkloadTargetID: key.TargetID, ComponentID: c.config.ComponentID,
	}, profileID, profileDigest, c.config.RenderTarget)
}

func pinObservationTarget(target *ioriv1.ControllerTarget, pin ObservationOpeningScopePin,
	profileID, profileDigest string, renderTarget bool) (ObservationTarget, []byte, bool) {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	if target.GetPlanState() != "usable" || summary.GetMode() != "active" || summary.GetGeneration() <= 0 ||
		summary.GetRevision() <= 0 || summary.GetRevision() != current.GetRevision() ||
		current.GetNormalizationVersion() <= 0 || !workloaddelivery.ValidMaterialDigest(current.GetSpecDigest()) ||
		address.GetAccountId() != pin.Address.AccountID || address.GetProjectId() != pin.Address.ProjectID ||
		address.GetApplicationId() != pin.Address.ApplicationID || address.GetEnvironmentId() != pin.Address.EnvironmentID {
		return ObservationTarget{}, nil, false
	}
	protected := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		protected = append(protected, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	targets, digest, ok := store.CanonicalFenceTargets(protected)
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: pin.WorkloadTargetID}) {
		return ObservationTarget{}, nil, false
	}
	policy, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&ioriv1.ControllerTarget{
		TrustedBuildState: target.GetTrustedBuildState(), ActiveTrustedBuildBarrier: target.GetActiveTrustedBuildBarrier(),
	})
	if err != nil {
		return ObservationTarget{}, nil, false
	}
	policyDigest := sha256.Sum256(policy)
	var render []byte
	var renderDigest string
	if renderTarget {
		render, renderDigest, err = guardrender.Project(target)
		if err != nil {
			return ObservationTarget{}, nil, false
		}
	}
	return ObservationTarget{
		Scope: statusevidence.Scope{Address: pin.Address, AssignmentGeneration: summary.GetGeneration(),
			SpecRevision: summary.GetRevision(), ProtectedTargetsDigest: digest},
		ClusterID: pin.ClusterID, ControllerID: pin.ControllerID,
		SpecDigest: current.GetSpecDigest(), NormalizationVersion: current.GetNormalizationVersion(),
		TrustedBuildDigest: "sha256:" + hex.EncodeToString(policyDigest[:]), WorkloadTargetID: pin.WorkloadTargetID,
		RenderTargetDigest: renderDigest,
		ComponentID:        pin.ComponentID, ProfileID: profileID, ProfileDigest: profileDigest,
	}, render, true
}

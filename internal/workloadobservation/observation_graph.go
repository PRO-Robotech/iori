// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ObservationStep задаёт владельца и полный набор непосредственных предшественников.
// Номера шагов начинаются с единицы и определяются порядком конфигурации.
type ObservationStep struct {
	Verifier     *OwnerReceiptVerifier
	Predecessors []uint16
}

// ObservationGraph хранит неизменяемую схему наблюдения из конфигурации установки.
type ObservationGraph struct {
	installationID string
	coordinator    string
	phase          ReceiptPhase
	steps          []ObservationStep
	digest         [sha256.Size]byte
}

func NewObservationGraph(installationID, coordinator string, steps []ObservationStep) (*ObservationGraph, error) {
	return newObservationGraph(installationID, coordinator, ReceiptGuardPhase, steps)
}

func newObservationGraph(installationID, coordinator string, phase ReceiptPhase, steps []ObservationStep) (*ObservationGraph, error) {
	if !jwsv1.ValidID(installationID) || !ownerhttp.ValidPeerURI(coordinator) ||
		len(steps) == 0 || len(steps) > walauthority.MaxObservationSteps {
		return nil, walauthority.ErrObservationInvalid
	}
	type stepIdentity struct {
		Owner        ReceiptOwner
		KeyID        string
		KeyDigest    [sha256.Size]byte
		Predecessors []uint16
	}
	installed := make([]ObservationStep, len(steps))
	identity := make([]stepIdentity, len(steps))
	owners := make(map[[sha256.Size]byte]ReceiptOwner, len(steps))
	for i, step := range steps {
		if step.Verifier == nil || step.Verifier.phase != phase || !step.Verifier.owner.valid() ||
			len(step.Predecessors) > i {
			return nil, walauthority.ErrObservationInvalid
		}
		dependencies := append([]uint16(nil), step.Predecessors...)
		slices.Sort(dependencies)
		for j, predecessor := range dependencies {
			if predecessor == 0 || int(predecessor) > i || (j > 0 && dependencies[j-1] == predecessor) {
				return nil, walauthority.ErrObservationInvalid
			}
		}
		verifier := *step.Verifier
		keyDigest := sha256.Sum256(verifier.key)
		if owner, exists := owners[keyDigest]; exists && owner != verifier.owner {
			return nil, walauthority.ErrObservationInvalid
		}
		owners[keyDigest] = verifier.owner
		installed[i] = ObservationStep{Verifier: &verifier, Predecessors: dependencies}
		identity[i] = stepIdentity{verifier.owner, verifier.kid, keyDigest, dependencies}
	}
	wire, err := json.Marshal(identity)
	if err != nil {
		return nil, walauthority.ErrObservationInvalid
	}
	if phase == ReceiptProjectionMetadataPhase {
		wire = append([]byte("iori-workload-observation-projection-metadata-graph/v1\x00"), wire...)
	}
	return &ObservationGraph{installationID: installationID, coordinator: coordinator,
		phase: phase, steps: installed, digest: sha256.Sum256(wire)}, nil
}

// ObservationTarget содержит точное назначение, полученное после штатного GetTarget.
type ObservationTarget struct {
	Scope                          statusevidence.Scope
	ClusterID, ControllerID        string
	SpecDigest, TrustedBuildDigest string
	RenderTargetDigest             string `json:",omitempty"`
	NormalizationVersion           int64
	WorkloadTargetID, ComponentID  string
	// Профиль закреплён доказательством. Владельцы проверяют его по живому плану.
	ProfileID, ProfileDigest string
}

type ObservationScope struct {
	Target             ObservationTarget
	ProofDigest        string
	RequestDigest      string
	OpenedAt, Deadline time.Time
}

type PreparedObservation struct {
	graph     *ObservationGraph
	scope     ObservationScope
	selectors []string
	opening   walauthority.ObservationOpening
}

// Prepare связывает проверенное доказательство, текущее назначение и точные
// селекторы, вычисленные установкой для этого чтения. Селектор не берут из
// запроса на шаг. Вход содержит только идентификаторы и дайджесты.
func (g *ObservationGraph) Prepare(now time.Time, scope ObservationScope, partition [sha256.Size]byte, slot uint8,
	selectors []string) (PreparedObservation, error) {
	if g == nil || len(g.steps) == 0 || len(selectors) != len(g.steps) || !scope.validAt(now) ||
		partition == ([sha256.Size]byte{}) || slot >= walauthority.MaxObservationSlots {
		return PreparedObservation{}, walauthority.ErrObservationInvalid
	}
	if g.phase == ReceiptProjectionMetadataPhase && (scope.Target.RenderTargetDigest != "" ||
		partition != guardQuotaPartition(g.installationID, scope.Target.Scope.Address, scope.Target.ControllerID)) {
		return PreparedObservation{}, walauthority.ErrObservationInvalid
	}
	for _, selector := range selectors {
		if !workloaddelivery.ValidMaterialDigest(selector) {
			return PreparedObservation{}, walauthority.ErrObservationInvalid
		}
	}
	wire, err := json.Marshal(struct {
		Installation, Coordinator string
		Phase                     ReceiptPhase
		Graph                     [sha256.Size]byte
		Target                    ObservationTarget
		Proof, Request            string
		OpenedAtMS, DeadlineMS    int64
		Partition                 [sha256.Size]byte
		Slot                      uint8
		Selectors                 []string
	}{g.installationID, g.coordinator, g.phase, g.digest, scope.Target, scope.ProofDigest, scope.RequestDigest,
		scope.OpenedAt.UnixMilli(), scope.Deadline.UnixMilli(), partition, slot, selectors})
	if err != nil {
		return PreparedObservation{}, walauthority.ErrObservationInvalid
	}
	digest := sha256.Sum256(append([]byte("iori-workload-observation-opening/v1\x00"), wire...))
	return PreparedObservation{graph: g, scope: scope, selectors: slices.Clone(selectors),
		opening: walauthority.ObservationOpening{Partition: partition, ScopeDigest: digest,
			Slot: slot, Steps: uint16(len(g.steps)), Deadline: scope.Deadline}}, nil
}

func (s ObservationScope) validAt(now time.Time) bool {
	target := s.Target
	scope := target.Scope
	address := scope.Address
	return validReceiptTime(s.OpenedAt) && validReceiptTime(s.Deadline) && !s.OpenedAt.After(now) &&
		now.Before(s.Deadline) && s.Deadline.After(s.OpenedAt) && s.Deadline.Sub(s.OpenedAt) <= vaultkv.MaxOperationTime &&
		jwsv1.ValidID(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		jwsv1.ValidID(target.ClusterID) && jwsv1.ValidID(target.ControllerID) && jwsv1.ValidID(target.WorkloadTargetID) &&
		jwsv1.ValidID(target.ComponentID) && jwsv1.ValidID(target.ProfileID) &&
		scope.AssignmentGeneration > 0 && scope.SpecRevision > 0 && target.NormalizationVersion > 0 &&
		workloaddelivery.ValidMaterialDigest(scope.ProtectedTargetsDigest) && workloaddelivery.ValidMaterialDigest(target.SpecDigest) &&
		workloaddelivery.ValidMaterialDigest(target.TrustedBuildDigest) && workloaddelivery.ValidMaterialDigest(target.ProfileDigest) &&
		(target.RenderTargetDigest == "" || workloaddelivery.ValidMaterialDigest(target.RenderTargetDigest)) &&
		workloaddelivery.ValidMaterialDigest(s.ProofDigest) && workloaddelivery.ValidMaterialDigest(s.RequestDigest)
}

func (p PreparedObservation) JournalOpening() walauthority.ObservationOpening {
	return p.opening
}

func (p PreparedObservation) Target() ObservationTarget {
	return p.scope.Target
}

type BoundObservation struct {
	prepared PreparedObservation
	window   walauthority.ObservationWindow
}

func (b BoundObservation) Target() ObservationTarget {
	return b.prepared.Target()
}

// BindAuthenticatedWindow принимает окно из подтверждённого Begin либо после
// аутентификации подписанного начала. Область пересчитывается из доверенных
// входов до проверки. Журнал сверяет идентификатор окна, эпоху и lease в CAS.
func (p PreparedObservation) BindAuthenticatedWindow(now time.Time, window walauthority.ObservationWindow) (BoundObservation, error) {
	opening := p.opening
	if !p.live(now) || window.ScopeDigest != opening.ScopeDigest || window.Partition != opening.Partition ||
		window.Slot != opening.Slot || window.Steps != opening.Steps || !window.Deadline.Equal(opening.Deadline) ||
		!jwsv1.ValidJTI(window.ID.String()) || window.Authority == ([sha256.Size]byte{}) ||
		window.AdmissionRevision == 0 || window.AdmissionRevision > math.MaxInt64 || window.LeaseID <= 0 {
		return BoundObservation{}, walauthority.ErrObservationInvalid
	}
	return BoundObservation{prepared: p, window: window}, nil
}

func (p PreparedObservation) live(now time.Time) bool {
	return p.graph != nil && !now.Before(p.scope.OpenedAt) && now.Before(p.scope.Deadline)
}

// ObservationOutcome несёт точный ответ владельца и квитанцию журнала.
// ResultDigest и MeasuredAt вычисляются из полного типизированного ответа,
// принятого под действующим удостоверением владельца.
type ObservationOutcome struct {
	Claim        walauthority.ObservationClaim
	ResultDigest string
	MeasuredAt   time.Time
	Receipt      string
}

type ReservedObservationStep struct {
	Claim walauthority.ObservationClaim
	Slot  ReceiptSlot
}

type ObservationClaimJournal interface {
	Claim(context.Context, walauthority.ObservationWindow, uint16, [sha256.Size]byte,
		[]walauthority.ObservationClaim) (walauthority.ObservationClaim, error)
	SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [sha256.Size]byte) error
}

var _ ObservationClaimJournal = (*walauthority.EtcdObservationJournal)(nil)

// Claim вызывается после штатной проверки удостоверения владельца и точного
// назначения. Существенное чтение начинается после подтверждения CAS.
func (b BoundObservation) Claim(ctx context.Context, journal ObservationClaimJournal, now time.Time, actor ReceiptOwner,
	step uint16, selector string, predecessors []ObservationOutcome) (ReservedObservationStep, error) {
	if journal == nil || !b.prepared.live(now) || step == 0 || step > b.window.Steps {
		return ReservedObservationStep{}, walauthority.ErrObservationInvalid
	}
	plan := b.prepared.graph.steps[step-1]
	if actor != plan.Verifier.owner || selector != b.prepared.selectors[step-1] {
		return ReservedObservationStep{}, walauthority.ErrObservationInvalid
	}
	required, ok := b.verifyPredecessorBinding(now, step, predecessors)
	if !ok {
		return ReservedObservationStep{}, walauthority.ErrObservationInvalid
	}
	claim, err := b.reserveStep(ctx, journal, step, required)
	if err != nil {
		return ReservedObservationStep{}, err
	}
	if claim.Step != step || claim.Binding != required.binding || !jwsv1.ValidJTI(claim.Nonce.String()) ||
		claim.ClaimedAt.Before(required.latest) || !claim.ClaimedAt.Before(b.window.Deadline) {
		return ReservedObservationStep{}, walauthority.ErrObservationUnavailable
	}
	return ReservedObservationStep{Claim: claim, Slot: b.receiptSlot(claim)}, nil
}

func (b BoundObservation) reserveStep(ctx context.Context, journal ObservationClaimJournal, step uint16,
	required observationPredecessorBinding) (walauthority.ObservationClaim, error) {
	if b.prepared.graph.phase != ReceiptProjectionMetadataPhase || !projectionMetadataRequiresAcceptedPredecessor(step) {
		return journal.Claim(ctx, b.window, step, required.binding, required.claims)
	}
	if step == ProjectionMetadataTransitionStep+1 {
		accepted, ok := journal.(observationAcceptedResultJournal)
		if !ok || len(required.claims) != 1 || required.claims[0].Step != ProjectionMetadataTransitionStep {
			return walauthority.ObservationClaim{}, walauthority.ErrObservationInvalid
		}
		return accepted.ClaimAfterAcceptedObservationResult(ctx, b.window, step, required.binding,
			required.claims[0], required.outcomeDigests[ProjectionMetadataTransitionStep])
	}
	accepted, ok := journal.(observationAcceptedPredecessorJournal)
	if !ok {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationInvalid
	}
	return accepted.ClaimAfterAcceptance(ctx, b.window, step, required.binding, required.claims)
}

type observationPredecessorBinding struct {
	binding        [sha256.Size]byte
	claims         []walauthority.ObservationClaim
	outcomeDigests [][sha256.Size]byte
	latest         time.Time
}

func (b BoundObservation) verifyPredecessorBinding(now time.Time, step uint16,
	predecessors []ObservationOutcome,
) (observationPredecessorBinding, bool) {
	if !b.prepared.live(now) || step == 0 || step > b.window.Steps {
		return observationPredecessorBinding{}, false
	}
	required := b.prepared.graph.steps[step-1].Predecessors
	if len(predecessors) != len(required) {
		return observationPredecessorBinding{}, false
	}
	outcomes, ok := b.indexOutcomes(predecessors)
	if !ok {
		return observationPredecessorBinding{}, false
	}
	digests := make([][sha256.Size]byte, b.window.Steps+1)
	claims := make([]walauthority.ObservationClaim, 0, len(predecessors))
	latest := b.prepared.scope.OpenedAt
	for _, predecessor := range required {
		outcome := outcomes[predecessor]
		digest, ok := b.verifyOutcome(now, outcome)
		if !ok {
			return observationPredecessorBinding{}, false
		}
		digests[predecessor] = digest
		claims = append(claims, outcome.Claim)
		if outcome.MeasuredAt.After(latest) {
			latest = outcome.MeasuredAt
		}
	}
	return observationPredecessorBinding{binding: b.stepBinding(step, digests), claims: claims, outcomeDigests: digests, latest: latest}, true
}

// SealedObservation позволяет победителю CAS сверить назначение после штатного
// GetTarget от имени координатора в пределах исходного срока наблюдения.
type SealedObservation struct {
	target              ObservationTarget
	checkedAt, deadline time.Time
}

// MatchesTarget сверяет назначение из заключительного GetTarget. Время
// берётся после его завершения.
func (s SealedObservation) MatchesTarget(now time.Time, current ObservationTarget) bool {
	return !s.checkedAt.IsZero() && !now.Before(s.checkedAt) && now.Before(s.deadline) && s.target == current
}

// SealOnce проверяет полный граф и закрывает окно. Победитель CAS заново
// выполняет GetTarget и сверяет назначение до штатной проверки proof и Consume.
func (b BoundObservation) SealOnce(ctx context.Context, journal ObservationClaimJournal, now time.Time,
	coordinator string, outcomes []ObservationOutcome) (SealedObservation, error) {
	if journal == nil || b.prepared.graph == nil || b.prepared.graph.phase != ReceiptGuardPhase {
		return SealedObservation{}, walauthority.ErrObservationInvalid
	}
	return b.sealOnce(ctx, observationJournalSealCommit(journal), now, coordinator, outcomes)
}

type verifiedObservationSeal struct {
	claims         []walauthority.ObservationClaim
	outcomeDigests [][sha256.Size]byte // Indexed by the verified step ordinal.
	digest         [sha256.Size]byte
}

type observationSealCommit func(context.Context, walauthority.ObservationWindow, verifiedObservationSeal) error

func observationJournalSealCommit(journal ObservationClaimJournal) observationSealCommit {
	return func(ctx context.Context, window walauthority.ObservationWindow, seal verifiedObservationSeal) error {
		return journal.SealOnce(ctx, window, seal.claims, seal.digest)
	}
}

func (b BoundObservation) sealOnce(ctx context.Context, commit observationSealCommit, now time.Time,
	coordinator string, outcomes []ObservationOutcome) (SealedObservation, error) {
	if b.prepared.graph == nil || coordinator != b.prepared.graph.coordinator {
		return SealedObservation{}, walauthority.ErrObservationInvalid
	}
	seal, err := b.verifySeal(now, outcomes)
	if err != nil {
		return SealedObservation{}, err
	}
	if err := commit(ctx, b.window, seal); err != nil {
		return SealedObservation{}, err
	}
	return SealedObservation{target: b.prepared.scope.Target, checkedAt: now, deadline: b.window.Deadline}, nil
}

func (b BoundObservation) verifySeal(now time.Time, outcomes []ObservationOutcome) (verifiedObservationSeal, error) {
	if !b.prepared.live(now) || len(outcomes) != int(b.window.Steps) {
		return verifiedObservationSeal{}, walauthority.ErrObservationInvalid
	}
	indexed, ok := b.indexOutcomes(outcomes)
	if !ok {
		return verifiedObservationSeal{}, walauthority.ErrObservationInvalid
	}
	claims := make([]walauthority.ObservationClaim, 0, len(outcomes))
	digests := make([][sha256.Size]byte, b.window.Steps+1)
	seal := sha256.New()
	seal.Write([]byte("iori-workload-observation-seal/v1\x00"))
	for step := uint16(1); step <= b.window.Steps; step++ {
		outcome := indexed[step]
		if outcome.Claim.Binding != b.stepBinding(step, digests) {
			return verifiedObservationSeal{}, walauthority.ErrObservationInvalid
		}
		for _, predecessor := range b.prepared.graph.steps[step-1].Predecessors {
			if indexed[predecessor].MeasuredAt.After(outcome.Claim.ClaimedAt) {
				return verifiedObservationSeal{}, walauthority.ErrObservationInvalid
			}
		}
		digest, ok := b.verifyOutcome(now, outcome)
		if !ok {
			return verifiedObservationSeal{}, walauthority.ErrObservationInvalid
		}
		digests[step] = digest
		seal.Write(digest[:])
		claims = append(claims, outcome.Claim)
	}
	return verifiedObservationSeal{claims: claims, outcomeDigests: digests, digest: [sha256.Size]byte(seal.Sum(nil))}, nil
}

func (b BoundObservation) indexOutcomes(outcomes []ObservationOutcome) ([]ObservationOutcome, bool) {
	indexed := make([]ObservationOutcome, b.window.Steps+1)
	for _, outcome := range outcomes {
		step := outcome.Claim.Step
		if step == 0 || step > b.window.Steps || indexed[step].Claim.Step != 0 {
			return nil, false
		}
		indexed[step] = outcome
	}
	return indexed, true
}

func (b BoundObservation) verifyOutcome(now time.Time, outcome ObservationOutcome) ([sha256.Size]byte, bool) {
	claim := outcome.Claim
	if claim.Step == 0 || claim.Binding == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, false
	}
	verifier := b.prepared.graph.steps[claim.Step-1].Verifier
	expected := OwnerReceipt{Slot: b.receiptSlot(claim), ResultDigest: outcome.ResultDigest, MeasuredAt: outcome.MeasuredAt}
	digest, err := verifier.Verify(now, claim.ClaimedAt, outcome.Receipt, expected)
	return digest, err == nil
}

func (b BoundObservation) receiptSlot(claim walauthority.ObservationClaim) ReceiptSlot {
	scope := b.prepared.scope
	// Квитанция подписывает момент CAS с наносекундной точностью через
	// InputDigest. Сам Binding хранит только исходные данные резервирования.
	input := sha256.New()
	input.Write([]byte("iori-workload-observation-claim/v1\x00"))
	input.Write(claim.Binding[:])
	input.Write([]byte(claim.ClaimedAt.UTC().Format(time.RFC3339Nano)))
	return ReceiptSlot{
		OpeningScopeDigest: fmt.Sprintf("sha256:%x", b.window.ScopeDigest), OpeningNonce: b.window.ID.String(),
		Phase: b.prepared.graph.phase, Step: claim.Step, Owner: b.prepared.graph.steps[claim.Step-1].Verifier.owner,
		Recipient: b.prepared.graph.coordinator, ClaimNonce: claim.Nonce.String(),
		SelectorDigest: b.prepared.selectors[claim.Step-1], InputDigest: fmt.Sprintf("sha256:%x", input.Sum(nil)),
		OpenedAt: scope.OpenedAt, Deadline: scope.Deadline,
	}
}

func (b BoundObservation) stepBinding(step uint16, results [][sha256.Size]byte) [sha256.Size]byte {
	input := sha256.New()
	input.Write([]byte("iori-workload-observation-step/v1\x00"))
	input.Write(b.window.ScopeDigest[:])
	input.Write(b.window.ID[:])
	var ordinal [2]byte
	binary.BigEndian.PutUint16(ordinal[:], step)
	input.Write(ordinal[:])
	for _, predecessor := range b.prepared.graph.steps[step-1].Predecessors {
		input.Write(results[predecessor][:])
	}
	return [sha256.Size]byte(input.Sum(nil))
}

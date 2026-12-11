// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"time"

	"filippo.io/edwards25519"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	observationOpeningType    = "iori-workload-observation-opening+jwt"
	maxObservationOpeningSize = 20 << 10
)

var (
	ErrObservationOpening    = errors.New("invalid workload observation opening")
	ErrObservationOpeningKey = errors.New("invalid workload observation opening key or scope")
)

// ObservationOpeningScopePin фиксирует установленную цель. Ревизию,
// поколение и профиль подтверждает штатное чтение при открытии окна.
type ObservationOpeningScopePin struct {
	Address                                                store.Address
	ClusterID, ControllerID, WorkloadTargetID, ComponentID string
}

type ObservationOpeningTrust struct {
	Graph         *ObservationGraph
	Issuer, KeyID string
	Authority     [sha256.Size]byte
	Scope         ObservationOpeningScopePin
}

type ObservationOpeningSigner struct {
	trust ObservationOpeningTrust
	key   ed25519.PrivateKey
}

func NewObservationOpeningSigner(trust ObservationOpeningTrust, key ed25519.PrivateKey) (*ObservationOpeningSigner, error) {
	return newObservationOpeningSigner(ReceiptGuardPhase, trust, key)
}

func newObservationOpeningSigner(phase ReceiptPhase, trust ObservationOpeningTrust, key ed25519.PrivateKey) (*ObservationOpeningSigner, error) {
	if len(key) != ed25519.PrivateKeySize || !key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
		return nil, ErrObservationOpeningKey
	}
	trust, err := installObservationOpeningTrust(phase, trust, key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	return &ObservationOpeningSigner{trust: trust, key: slices.Clone(key)}, nil
}

type ObservationOpeningVerifier struct {
	trust ObservationOpeningTrust
	key   ed25519.PublicKey
}

func NewObservationOpeningVerifier(trust ObservationOpeningTrust, key ed25519.PublicKey) (*ObservationOpeningVerifier, error) {
	return newObservationOpeningVerifier(ReceiptGuardPhase, trust, key)
}

func newObservationOpeningVerifier(phase ReceiptPhase, trust ObservationOpeningTrust, key ed25519.PublicKey) (*ObservationOpeningVerifier, error) {
	trust, err := installObservationOpeningTrust(phase, trust, key)
	if err != nil {
		return nil, err
	}
	return &ObservationOpeningVerifier{trust: trust, key: slices.Clone(key)}, nil
}

func installObservationOpeningTrust(phase ReceiptPhase, trust ObservationOpeningTrust, key ed25519.PublicKey) (ObservationOpeningTrust, error) {
	pin := trust.Scope
	if !trust.hasPhase(phase) || len(trust.Graph.steps) == 0 || !ownerhttp.ValidPeerURI(trust.Issuer) ||
		!jwsv1.ValidID(trust.KeyID) || trust.Authority == ([sha256.Size]byte{}) ||
		!jwsv1.ValidID(pin.Address.AccountID) || !jwsv1.ValidID(pin.Address.ProjectID) ||
		!jwsv1.ValidApplicationID(pin.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(pin.Address.EnvironmentID) ||
		!jwsv1.ValidID(pin.ClusterID) || !jwsv1.ValidID(pin.ControllerID) ||
		!jwsv1.ValidID(pin.WorkloadTargetID) || !jwsv1.ValidID(pin.ComponentID) {
		return ObservationOpeningTrust{}, ErrObservationOpeningKey
	}
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !slices.Equal(point.Bytes(), key) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ObservationOpeningTrust{}, ErrObservationOpeningKey
	}
	for _, step := range trust.Graph.steps {
		if step.Verifier.owner.Identity == trust.Issuer || key.Equal(step.Verifier.key) {
			return ObservationOpeningTrust{}, ErrObservationOpeningKey
		}
	}
	graph := *trust.Graph
	trust.Graph = &graph
	return trust, nil
}

func (t ObservationOpeningTrust) hasPhase(phase ReceiptPhase) bool {
	return t.Graph != nil && t.Graph.phase == phase
}

// Sign выпускает начало для одного установленного владельца после
// подтверждённого Begin координатора. Данные окна не берутся из запроса.
func (s *ObservationOpeningSigner) Sign(now time.Time, observation GuardObservation, step uint16) (string, error) {
	if s == nil || !s.trust.hasPhase(ReceiptGuardPhase) || observation.coordinator == nil || observation.target == nil {
		return "", ErrObservationOpening
	}
	return s.signStepOpening(now, observation.bound, observationOpeningType, step)
}

func (s *ObservationOpeningSigner) signStepOpening(now time.Time, bound BoundObservation, kind string, step uint16) (string, error) {
	if step == 0 || int(step) > len(s.trust.Graph.steps) {
		return "", ErrObservationOpening
	}
	owner := s.trust.Graph.steps[step-1].Verifier.owner
	return s.signBoundOpening(now, bound, kind, owner.Identity, owner.Role, step)
}

func (s *ObservationOpeningSigner) signBoundOpening(now time.Time, bound BoundObservation, kind, recipient string,
	role ReceiptRole, step uint16) (string, error) {
	graph := bound.prepared.graph
	want := s.trust.Graph
	if graph == nil || graph.installationID != want.installationID || graph.coordinator != want.coordinator ||
		graph.phase != want.phase || graph.digest != want.digest || len(bound.prepared.selectors) != len(want.steps) {
		return "", ErrObservationOpening
	}
	scope, window := bound.prepared.scope, bound.window
	if !validReceiptTime(scope.OpenedAt) || !window.Deadline.Equal(scope.Deadline) || !validReceiptTime(window.Deadline) {
		return "", ErrObservationOpening
	}
	claims := observationOpeningClaims{
		Version: 1, Issuer: s.trust.Issuer, Coordinator: want.coordinator, Installation: want.installationID,
		Phase: want.phase, Role: role, Recipient: recipient, Step: step,
		GraphDigest: openingMaterialDigest(want.digest), Selectors: bound.prepared.selectors,
		ProofDigest: scope.ProofDigest, RequestDigest: scope.RequestDigest, OpenedAtMS: scope.OpenedAt.UnixMilli(),
		Target: openingTargetFromScope(scope.Target), Window: openingWindowFromNative(window),
	}
	if _, err := s.trust.bind(now, claims); err != nil {
		return "", err
	}
	header, err := ownerReceiptSegment(ownerReceiptHeader{"Ed25519", s.trust.KeyID, kind})
	if err != nil {
		return "", ErrObservationOpening
	}
	body, err := ownerReceiptSegment(claims)
	if err != nil {
		return "", ErrObservationOpening
	}
	input := header + "." + body
	encoding := base64.RawURLEncoding
	if len(input)+1+encoding.EncodedLen(ed25519.SignatureSize) > maxObservationOpeningSize {
		return "", ErrObservationOpening
	}
	return input + "." + encoding.EncodeToString(ed25519.Sign(s.key, []byte(input))), nil
}

// VerifiedObservationOpening несёт окно одного проверенного шага. Даже
// другой корректный шаг того же окна требует своего подписанного начала.
type VerifiedObservationOpening struct {
	bound    BoundObservation
	owner    ReceiptOwner
	step     uint16
	selector string
	witness  observationOpeningWitness
}

func (o VerifiedObservationOpening) Target() ObservationTarget { return o.bound.Target() }

func (o VerifiedObservationOpening) Deadline() time.Time { return o.bound.window.Deadline }

func (o VerifiedObservationOpening) Owner() ReceiptOwner { return o.owner }

func (o VerifiedObservationOpening) SelectorDigest() string { return o.selector }

// SameWindow compares the full authenticated window and its installed selectors.
func (o VerifiedObservationOpening) SameWindow(other VerifiedObservationOpening) bool {
	return o.step != 0 && other.step != 0 && o.bound.sameOpening(other.bound)
}

// VerifyPredecessors authenticates the complete direct dependency of the step.
func (o VerifiedObservationOpening) VerifyPredecessors(now time.Time, predecessors []ObservationOutcome) error {
	if _, ok := o.bound.verifyPredecessorBinding(now, o.step, predecessors); !ok {
		return ErrObservationReservation
	}
	return nil
}

// VerifyClaim binds the claim to the verified step and exact predecessor receipts.
func (o VerifiedObservationOpening) VerifyClaim(now time.Time, predecessors []ObservationOutcome,
	claim walauthority.ObservationClaim,
) error {
	required, ok := o.bound.verifyPredecessorBinding(now, o.step, predecessors)
	if !ok || claim.Step != o.step || claim.Binding != required.binding || !jwsv1.ValidJTI(claim.Nonce.String()) ||
		claim.ClaimedAt.Before(required.latest) || claim.ClaimedAt.After(now) || !claim.ClaimedAt.Before(o.Deadline()) {
		return ErrObservationReservation
	}
	return nil
}

// VerifyOutcome checks the addressed step's signed result. The caller
// derives the outcome digest from the complete typed owner response.
func (o VerifiedObservationOpening) VerifyOutcome(now time.Time, outcome ObservationOutcome) error {
	_, err := o.verifyOutcomeDigest(now, outcome)
	return err
}

func (o VerifiedObservationOpening) verifyOutcomeDigest(now time.Time, outcome ObservationOutcome) ([sha256.Size]byte, error) {
	if o.step == 0 || o.step != outcome.Claim.Step || !o.bound.prepared.live(now) {
		return [sha256.Size]byte{}, ErrOwnerReceipt
	}
	digest, ok := o.bound.verifyOutcome(now, outcome)
	if !ok {
		return [sha256.Size]byte{}, ErrOwnerReceipt
	}
	return digest, nil
}

// Claim резервирует шаг после штатного допуска владельца. Подпись начала
// подтверждает область окна, а действующее право проверяется отдельно.
func (o VerifiedObservationOpening) Claim(ctx context.Context, journal ObservationClaimJournal, now time.Time,
	predecessors []ObservationOutcome) (ReservedObservationStep, error) {
	return o.bound.Claim(ctx, journal, now, o.owner, o.step, o.selector, predecessors)
}

// StepOwner returns an addressed owner from the installed trusted graph.
func (v *ObservationOpeningVerifier) StepOwner(step uint16) (ReceiptOwner, bool) {
	return v.stepOwner(ReceiptGuardPhase, step)
}

func (v *ObservationOpeningVerifier) stepOwner(phase ReceiptPhase, step uint16) (ReceiptOwner, bool) {
	if v == nil || !v.trust.hasPhase(phase) || step == 0 || int(step) > len(v.trust.Graph.steps) {
		return ReceiptOwner{}, false
	}
	return v.trust.Graph.steps[step-1].Verifier.owner, true
}

// PodClaimOwner returns the Guard's owner only for a step directly following
// its exact Projection read. The stock route pins the complete graph too.
func (v *ObservationOpeningVerifier) PodClaimOwner(step uint16) (ReceiptOwner, bool) {
	owner, ok := v.StepOwner(step)
	if !ok || owner.Role != ReceiptGuardRole {
		return ReceiptOwner{}, false
	}
	predecessors := v.trust.Graph.steps[step-1].Predecessors
	if len(predecessors) != 1 {
		return ReceiptOwner{}, false
	}
	projection, ok := v.StepOwner(predecessors[0])
	if !ok || projection.Role != ReceiptProjectionRole || projection.Identity == owner.Identity {
		return ReceiptOwner{}, false
	}
	return owner, true
}

// Verify принимает идентичность владельца из установленного профиля,
// сопоставленного с проверенным TLS-запросом, и дайджест точного селектора.
func (v *ObservationOpeningVerifier) Verify(now time.Time, signed string, owner ReceiptOwner, step uint16,
	selector string) (VerifiedObservationOpening, error) {
	return v.verifyStep(now, signed, ReceiptGuardPhase, observationOpeningType, owner, step, selector)
}

func (v *ObservationOpeningVerifier) verifyStep(now time.Time, signed string, phase ReceiptPhase, kind string,
	owner ReceiptOwner, step uint16, selector string) (VerifiedObservationOpening, error) {
	if !workloaddelivery.ValidMaterialDigest(selector) {
		return VerifiedObservationOpening{}, ErrObservationOpening
	}
	opening, err := v.verifyOpening(now, signed, phase, kind, owner, step)
	if err != nil || opening.selector != selector {
		return VerifiedObservationOpening{}, ErrObservationOpening
	}
	return opening, nil
}

func (v *ObservationOpeningVerifier) verifyOpening(now time.Time, signed string, phase ReceiptPhase, kind string,
	owner ReceiptOwner, step uint16) (VerifiedObservationOpening, error) {
	if expected, ok := v.stepOwner(phase, step); !ok || owner != expected {
		return VerifiedObservationOpening{}, ErrObservationOpening
	}
	claims, ok := v.verifyOpeningSignature(signed, kind)
	if !ok {
		return VerifiedObservationOpening{}, ErrObservationOpening
	}
	return v.bindSignedOpening(now, signed, claims, owner, step)
}

func (v *ObservationOpeningVerifier) bindSignedOpening(now time.Time, signed string, claims observationOpeningClaims,
	owner ReceiptOwner, step uint16) (VerifiedObservationOpening, error) {
	if claims.Step != step || claims.Role != owner.Role || claims.Recipient != owner.Identity {
		return VerifiedObservationOpening{}, ErrObservationOpening
	}
	bound, err := v.trust.bind(now, claims)
	if err != nil {
		return VerifiedObservationOpening{}, err
	}
	return VerifiedObservationOpening{bound: bound, owner: owner, step: step, selector: bound.prepared.selectors[step-1],
		witness: observationOpeningWitness{Compact: sha256.Sum256([]byte(signed)), IssuerKey: sha256.Sum256(v.key),
			Issuer: v.trust.Issuer, KeyID: v.trust.KeyID}}, nil
}

func (v *ObservationOpeningVerifier) verifyOpeningSignature(signed, kind string) (observationOpeningClaims, bool) {
	var claims observationOpeningClaims
	proof, ok := jwsv1.DecodeBounded(signed, kind, maxObservationOpeningSize, &claims)
	if !ok || proof.KeyID != v.trust.KeyID || !ed25519.Verify(v.key, proof.SigningInput, proof.Signature) {
		return observationOpeningClaims{}, false
	}
	return claims, true
}

func (t ObservationOpeningTrust) bind(now time.Time, claims observationOpeningClaims) (BoundObservation, error) {
	graph := t.Graph
	if claims.Version != 1 || claims.Phase != graph.phase || claims.Issuer != t.Issuer ||
		claims.Installation != graph.installationID || claims.Coordinator != graph.coordinator ||
		claims.GraphDigest != openingMaterialDigest(graph.digest) {
		return BoundObservation{}, ErrObservationOpening
	}
	target, ok := claims.Target.toScope()
	if !ok || t.Scope != (ObservationOpeningScopePin{
		Address: target.Scope.Address, ClusterID: target.ClusterID, ControllerID: target.ControllerID,
		WorkloadTargetID: target.WorkloadTargetID, ComponentID: target.ComponentID,
	}) {
		return BoundObservation{}, ErrObservationOpening
	}
	window, ok := claims.Window.toNative()
	if !ok || window.Authority != t.Authority {
		return BoundObservation{}, ErrObservationOpening
	}
	scope := ObservationScope{Target: target, ProofDigest: claims.ProofDigest, RequestDigest: claims.RequestDigest,
		OpenedAt: time.UnixMilli(claims.OpenedAtMS).UTC(), Deadline: window.Deadline}
	prepared, err := graph.Prepare(now, scope, window.Partition, window.Slot, claims.Selectors)
	if err != nil {
		return BoundObservation{}, ErrObservationOpening
	}
	bound, err := prepared.BindAuthenticatedWindow(now, window)
	if err != nil {
		return BoundObservation{}, ErrObservationOpening
	}
	return bound, nil
}

type observationOpeningClaims struct {
	Version       int                      `json:"sv"`
	Issuer        string                   `json:"iss"`
	Recipient     string                   `json:"aud"`
	Coordinator   string                   `json:"coordinator"`
	Installation  string                   `json:"installation"`
	Phase         ReceiptPhase             `json:"phase"`
	Role          ReceiptRole              `json:"role"`
	Step          uint16                   `json:"step"`
	GraphDigest   string                   `json:"graph_digest"`
	ProofDigest   string                   `json:"proof_digest"`
	RequestDigest string                   `json:"request_digest"`
	OpenedAtMS    int64                    `json:"opened_at_ms"`
	Selectors     []string                 `json:"selectors"`
	Target        observationOpeningTarget `json:"target"`
	Window        observationOpeningWindow `json:"window"`
}

type observationOpeningAddress struct {
	AccountID     string `json:"account_id"`
	ProjectID     string `json:"project_id"`
	ApplicationID string `json:"application_id"`
	EnvironmentID string `json:"environment_id"`
}

type observationOpeningTarget struct {
	Address                observationOpeningAddress `json:"address"`
	ClusterID              string                    `json:"cluster_id"`
	ControllerID           string                    `json:"controller_id"`
	AssignmentGeneration   string                    `json:"assignment_generation"`
	SpecRevision           string                    `json:"spec_revision"`
	SpecDigest             string                    `json:"spec_digest"`
	ProtectedTargetsDigest string                    `json:"protected_targets_digest"`
	TrustedBuildDigest     string                    `json:"trusted_build_digest"`
	RenderTargetDigest     string                    `json:"render_target_digest,omitempty"`
	NormalizationVersion   string                    `json:"normalization_version"`
	WorkloadTargetID       string                    `json:"workload_target_id"`
	ComponentID            string                    `json:"component_id"`
	ProfileID              string                    `json:"profile_id"`
	ProfileDigest          string                    `json:"profile_digest"`
}

func openingTargetFromScope(t ObservationTarget) observationOpeningTarget {
	return observationOpeningTarget{
		Address: observationOpeningAddress(t.Scope.Address), ClusterID: t.ClusterID, ControllerID: t.ControllerID,
		AssignmentGeneration: strconv.FormatInt(t.Scope.AssignmentGeneration, 10), SpecRevision: strconv.FormatInt(t.Scope.SpecRevision, 10),
		SpecDigest: t.SpecDigest, ProtectedTargetsDigest: t.Scope.ProtectedTargetsDigest, TrustedBuildDigest: t.TrustedBuildDigest,
		RenderTargetDigest:   t.RenderTargetDigest,
		NormalizationVersion: strconv.FormatInt(t.NormalizationVersion, 10), WorkloadTargetID: t.WorkloadTargetID,
		ComponentID: t.ComponentID, ProfileID: t.ProfileID, ProfileDigest: t.ProfileDigest,
	}
}

func (t observationOpeningTarget) toScope() (ObservationTarget, bool) {
	generation := openingPositiveDecimal(t.AssignmentGeneration)
	revision := openingPositiveDecimal(t.SpecRevision)
	normalization := openingPositiveDecimal(t.NormalizationVersion)
	if generation == 0 || revision == 0 || normalization == 0 {
		return ObservationTarget{}, false
	}
	return ObservationTarget{
		Scope: statusevidence.Scope{Address: store.Address(t.Address), AssignmentGeneration: generation, SpecRevision: revision,
			ProtectedTargetsDigest: t.ProtectedTargetsDigest},
		ClusterID: t.ClusterID, ControllerID: t.ControllerID, SpecDigest: t.SpecDigest, TrustedBuildDigest: t.TrustedBuildDigest,
		RenderTargetDigest:   t.RenderTargetDigest,
		NormalizationVersion: normalization, WorkloadTargetID: t.WorkloadTargetID, ComponentID: t.ComponentID,
		ProfileID: t.ProfileID, ProfileDigest: t.ProfileDigest,
	}, true
}

type observationOpeningWindow struct {
	ID                string `json:"id"`
	Partition         string `json:"partition"`
	ScopeDigest       string `json:"scope_digest"`
	Authority         string `json:"authority"`
	Slot              uint8  `json:"slot"`
	Steps             uint16 `json:"steps"`
	AdmissionRevision string `json:"admission_revision"`
	LeaseID           string `json:"lease_id"`
	DeadlineMS        int64  `json:"deadline_ms"`
}

func openingWindowFromNative(w walauthority.ObservationWindow) observationOpeningWindow {
	return observationOpeningWindow{
		ID: w.ID.String(), Partition: openingMaterialDigest(w.Partition), ScopeDigest: openingMaterialDigest(w.ScopeDigest),
		Authority: openingMaterialDigest(w.Authority), Slot: w.Slot, Steps: w.Steps,
		AdmissionRevision: strconv.FormatUint(w.AdmissionRevision, 10), LeaseID: strconv.FormatInt(w.LeaseID, 10),
		DeadlineMS: w.Deadline.UnixMilli(),
	}
}

func (w observationOpeningWindow) toNative() (walauthority.ObservationWindow, bool) {
	if !jwsv1.ValidJTI(w.ID) || w.DeadlineMS <= 0 || w.DeadlineMS > jwsv1.MaxSafeEpoch {
		return walauthority.ObservationWindow{}, false
	}
	id, err := uuid.Parse(w.ID)
	partition, validPartition := parseOpeningMaterialDigest(w.Partition)
	scope, validScope := parseOpeningMaterialDigest(w.ScopeDigest)
	authority, validAuthority := parseOpeningMaterialDigest(w.Authority)
	revision, lease := openingPositiveDecimal(w.AdmissionRevision), openingPositiveDecimal(w.LeaseID)
	if err != nil || !validPartition || !validScope || !validAuthority || revision == 0 || lease == 0 {
		return walauthority.ObservationWindow{}, false
	}
	return walauthority.ObservationWindow{
		ObservationOpening: walauthority.ObservationOpening{Partition: partition, ScopeDigest: scope,
			Slot: w.Slot, Steps: w.Steps, Deadline: time.UnixMilli(w.DeadlineMS).UTC()},
		ID: id, Authority: authority, AdmissionRevision: uint64(revision), LeaseID: lease,
	}, true
}

// Целочисленные координаты PostgreSQL и etcd выходят за точность числа JCS.
func openingPositiveDecimal(value string) int64 {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
		return 0
	}
	return n
}

func openingMaterialDigest(sum [sha256.Size]byte) string {
	return "sha256:" + hex.EncodeToString(sum[:])
}

func parseOpeningMaterialDigest(value string) ([sha256.Size]byte, bool) {
	var sum [sha256.Size]byte
	if !workloaddelivery.ValidMaterialDigest(value) {
		return sum, false
	}
	_, err := hex.Decode(sum[:], []byte(value[len("sha256:"):]))
	return sum, err == nil
}

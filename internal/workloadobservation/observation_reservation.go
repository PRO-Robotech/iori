// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	observationReservationType    = "iori-workload-observation-reservation+jwt"
	maxObservationReservationSize = 8 << 10
)

var ErrObservationReservation = errors.New("invalid workload observation reservation")

type observationOpeningWitness struct {
	Compact, IssuerKey [sha256.Size]byte
	Issuer, KeyID      string
}

// ClaimAndSign выдаёт подписанную квитанцию только после подтверждённого CAS.
// Вызывающий проверяет действующее удостоверение владельца перед резервированием.
func (s *ObservationOpeningSigner) ClaimAndSign(ctx context.Context, journal ObservationClaimJournal, now time.Time,
	opening VerifiedObservationOpening, predecessors []ObservationOutcome) (ReservedObservationStep, string, error) {
	if s == nil || ctx == nil || len(s.key) != ed25519.PrivateKeySize ||
		!opening.matchesReservationTrust(now, s.trust, s.key.Public().(ed25519.PublicKey)) {
		return ReservedObservationStep{}, "", ErrObservationReservation
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if ctx.Err() != nil {
		return ReservedObservationStep{}, "", walauthority.ErrObservationUnavailable
	}
	reserved, err := opening.Claim(ctx, journal, now, predecessors)
	if err != nil {
		return ReservedObservationStep{}, "", err
	}
	reserved.Claim.ClaimedAt = reserved.Claim.ClaimedAt.UTC()
	claims := observationReservationClaims{
		Version: 1, Issuer: s.trust.Issuer, Recipient: opening.owner.Identity, Role: opening.owner.Role,
		Phase: ReceiptGuardPhase, Step: opening.step, SelectorDigest: opening.selector,
		OpeningDigest: openingMaterialDigest(opening.witness.Compact), ScopeDigest: reserved.Slot.OpeningScopeDigest,
		WindowID: reserved.Slot.OpeningNonce, ClaimNonce: reserved.Claim.Nonce.String(),
		ClaimBinding: openingMaterialDigest(reserved.Claim.Binding), InputDigest: reserved.Slot.InputDigest,
		ClaimedAt: reserved.Claim.ClaimedAt.Format(time.RFC3339Nano), DeadlineMS: opening.Deadline().UnixMilli(),
	}
	header, err := ownerReceiptSegment(ownerReceiptHeader{"Ed25519", s.trust.KeyID, observationReservationType})
	if err != nil {
		return ReservedObservationStep{}, "", ErrObservationReservation
	}
	body, err := ownerReceiptSegment(claims)
	if err != nil {
		return ReservedObservationStep{}, "", ErrObservationReservation
	}
	input := header + "." + body
	encoding := base64.RawURLEncoding
	if len(input)+1+encoding.EncodedLen(ed25519.SignatureSize) > maxObservationReservationSize {
		return ReservedObservationStep{}, "", ErrObservationReservation
	}
	signed := input + "." + encoding.EncodeToString(ed25519.Sign(s.key, []byte(input)))
	if ctx.Err() != nil {
		return ReservedObservationStep{}, "", walauthority.ErrObservationUnavailable
	}
	return reserved, signed, nil
}

// VerifyReservation проверяет ответ на запрос резервирования текущего чтения.
// Для нового чтения требуется отдельный CAS. Свежий допуск проверяется у владельца.
func (v *ObservationOpeningVerifier) VerifyReservation(now time.Time, signed string, opening VerifiedObservationOpening) (ReservedObservationStep, error) {
	if v == nil || !opening.matchesReservationTrust(now, v.trust, v.key) {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	var claims observationReservationClaims
	proof, ok := jwsv1.DecodeBounded(signed, observationReservationType, maxObservationReservationSize, &claims)
	window := opening.bound.window
	if !ok || proof.KeyID != v.trust.KeyID || claims.Version != 1 || claims.Issuer != v.trust.Issuer ||
		claims.Phase != ReceiptGuardPhase || claims.Recipient != opening.owner.Identity || claims.Role != opening.owner.Role ||
		claims.Step != opening.step || claims.SelectorDigest != opening.selector ||
		claims.OpeningDigest != openingMaterialDigest(opening.witness.Compact) ||
		claims.ScopeDigest != openingMaterialDigest(window.ScopeDigest) || claims.WindowID != window.ID.String() ||
		claims.DeadlineMS != window.Deadline.UnixMilli() || !ed25519.Verify(v.key, proof.SigningInput, proof.Signature) {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	claimedAt, err := time.Parse(time.RFC3339Nano, claims.ClaimedAt)
	if err != nil || claimedAt.UTC().Format(time.RFC3339Nano) != claims.ClaimedAt ||
		claimedAt.Before(opening.bound.prepared.scope.OpenedAt) || claimedAt.After(now) || !claimedAt.Before(window.Deadline) {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	binding, valid := parseOpeningMaterialDigest(claims.ClaimBinding)
	if !valid || binding == ([sha256.Size]byte{}) || !jwsv1.ValidJTI(claims.ClaimNonce) {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	nonce, err := uuid.Parse(claims.ClaimNonce)
	if err != nil {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	claim := walauthority.ObservationClaim{Step: opening.step, Nonce: nonce, Binding: binding, ClaimedAt: claimedAt.UTC()}
	slot := opening.bound.receiptSlot(claim)
	if claims.InputDigest != slot.InputDigest {
		return ReservedObservationStep{}, ErrObservationReservation
	}
	return ReservedObservationStep{Claim: claim, Slot: slot}, nil
}

type ObservationConfirmationJournal interface {
	Confirm(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error
}

type ObservationAcceptanceJournal interface {
	AcceptConfirmation(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error
}

// ConfirmReservation резервирует единственную позднюю проверку допуска.
// Вызывающий аутентифицирует владельца до CAS и проверяет текущее назначение
// после подтверждения CAS, в пределах исходного срока наблюдения.
func (v *ObservationOpeningVerifier) ConfirmReservation(ctx context.Context, journal ObservationConfirmationJournal, now time.Time,
	signed string, opening VerifiedObservationOpening) error {
	if journal == nil {
		return ErrObservationReservation
	}
	return v.applyReservation(ctx, now, signed, opening, journal.Confirm)
}

// AcceptReservation durably records a successful live authorization of the
// reserved check. The caller invokes it after the live check on the same claim.
func (v *ObservationOpeningVerifier) AcceptReservation(ctx context.Context, journal ObservationAcceptanceJournal, now time.Time,
	signed string, opening VerifiedObservationOpening) error {
	if journal == nil {
		return ErrObservationReservation
	}
	return v.applyReservation(ctx, now, signed, opening, journal.AcceptConfirmation)
}

func (v *ObservationOpeningVerifier) applyReservation(ctx context.Context, now time.Time, signed string, opening VerifiedObservationOpening,
	apply func(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error) error {
	if ctx == nil {
		return ErrObservationReservation
	}
	reserved, err := v.VerifyReservation(now, signed, opening)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, opening.Deadline())
	defer cancel()
	if ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	if err := apply(ctx, opening.bound.window, reserved.Claim); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return walauthority.ErrObservationUnavailable
	}
	return nil
}

func (o VerifiedObservationOpening) matchesReservationTrust(now time.Time, trust ObservationOpeningTrust, key ed25519.PublicKey) bool {
	if trust.Graph == nil || len(key) != ed25519.PublicKeySize || !o.bound.prepared.live(now) ||
		o.witness.Compact == ([sha256.Size]byte{}) || o.witness.Issuer != trust.Issuer ||
		o.witness.KeyID != trust.KeyID || o.witness.IssuerKey != sha256.Sum256(key) ||
		o.bound.window.Authority != trust.Authority || o.step == 0 || int(o.step) > len(trust.Graph.steps) ||
		trust.Graph.steps[o.step-1].Verifier.owner != o.owner {
		return false
	}
	graph, target := o.bound.prepared.graph, o.bound.Target()
	return graph.digest == trust.Graph.digest && graph.installationID == trust.Graph.installationID &&
		graph.coordinator == trust.Graph.coordinator && trust.Scope == (ObservationOpeningScopePin{
		Address: target.Scope.Address, ClusterID: target.ClusterID, ControllerID: target.ControllerID,
		WorkloadTargetID: target.WorkloadTargetID, ComponentID: target.ComponentID,
	})
}

type observationReservationClaims struct {
	Version        int          `json:"sv"`
	Issuer         string       `json:"iss"`
	Recipient      string       `json:"aud"`
	Role           ReceiptRole  `json:"role"`
	Phase          ReceiptPhase `json:"phase"`
	Step           uint16       `json:"step"`
	SelectorDigest string       `json:"selector_digest"`
	OpeningDigest  string       `json:"opening_digest"`
	ScopeDigest    string       `json:"scope_digest"`
	WindowID       string       `json:"window_id"`
	ClaimNonce     string       `json:"claim_nonce"`
	ClaimBinding   string       `json:"claim_binding"`
	InputDigest    string       `json:"input_digest"`
	ClaimedAt      string       `json:"claimed_at"`
	DeadlineMS     int64        `json:"deadline_ms"`
}

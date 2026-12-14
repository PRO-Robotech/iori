// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"filippo.io/edwards25519"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	ownerReceiptType                = "iori-workload-observation-owner-receipt+jwt"
	ownerOutcomeDomain              = "iori-workload-observation-owner-outcome/v1\x00"
	projectionMetadataReceiptType   = "iori-workload-observation-projection-metadata-receipt+jwt"
	projectionMetadataOutcomeDomain = "iori-workload-observation-projection-metadata-outcome/v1\x00"
	maxOwnerReceiptSize             = 8 << 10 // Includes two SPIFFE URIs of up to 2048 bytes each.
)

var (
	ErrOwnerReceipt    = errors.New("invalid workload observation owner receipt")
	ErrOwnerReceiptKey = errors.New("invalid workload observation owner receipt key")
)

type ReceiptPhase string

const (
	ReceiptGuardPhase              ReceiptPhase = "guard"
	ReceiptProjectionMetadataPhase ReceiptPhase = "projection-metadata"
)

type ReceiptRole string

const (
	ReceiptEffectRole     ReceiptRole = "effect"
	ReceiptPlanRole       ReceiptRole = "plan"
	ReceiptProfileRole    ReceiptRole = "profile"
	ReceiptProjectionRole ReceiptRole = "projection"
	ReceiptGuardRole      ReceiptRole = "guard"
)

// ReceiptOwner identifies the installed signer for one read-only role.
type ReceiptOwner struct {
	Role     ReceiptRole
	Identity string // Exact installed SPIFFE URI.
}

func (o ReceiptOwner) valid() bool {
	switch o.Role {
	case ReceiptEffectRole, ReceiptPlanRole, ReceiptProfileRole, ReceiptProjectionRole, ReceiptGuardRole:
		return ownerhttp.ValidPeerURI(o.Identity)
	default:
		return false
	}
}

// ReceiptSlot describes one step of an authenticated opening. The verifier
// obtains it from the installed observation and its claimed step, independently
// of any receipt being verified. OpeningScopeDigest covers the full opening.
type ReceiptSlot struct {
	OpeningScopeDigest string
	OpeningNonce       string
	Phase              ReceiptPhase
	Step               uint16
	Owner              ReceiptOwner
	Recipient          string // Exact installed SPIFFE URI of the coordinator.
	ClaimNonce         string
	SelectorDigest     string
	InputDigest        string
	OpenedAt, Deadline time.Time
}

// OwnerReceipt binds the exact metadata result of one owner read to its slot.
// The caller computes ResultDigest from the complete response metadata.
type OwnerReceipt struct {
	Slot         ReceiptSlot
	ResultDigest string
	MeasuredAt   time.Time
}

type OwnerReceiptSigner struct {
	owner ReceiptOwner
	phase ReceiptPhase
	kid   string
	key   ed25519.PrivateKey
}

func NewOwnerReceiptSigner(owner ReceiptOwner, kid string, key ed25519.PrivateKey) (*OwnerReceiptSigner, error) {
	return newOwnerReceiptSigner(ReceiptGuardPhase, owner, kid, key)
}

func newOwnerReceiptSigner(phase ReceiptPhase, owner ReceiptOwner, kid string, key ed25519.PrivateKey) (*OwnerReceiptSigner, error) {
	if !owner.valid() || !jwsv1.ValidID(kid) || len(key) != ed25519.PrivateKeySize ||
		!key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
		return nil, ErrOwnerReceiptKey
	}
	return &OwnerReceiptSigner{owner: owner, phase: phase, kid: kid, key: slices.Clone(key)}, nil
}

type OwnerReceiptVerifier struct {
	owner ReceiptOwner
	phase ReceiptPhase
	kid   string
	key   ed25519.PublicKey
}

func NewOwnerReceiptVerifier(owner ReceiptOwner, kid string, key ed25519.PublicKey) (*OwnerReceiptVerifier, error) {
	return newOwnerReceiptVerifier(ReceiptGuardPhase, owner, kid, key)
}

func newOwnerReceiptVerifier(phase ReceiptPhase, owner ReceiptOwner, kid string, key ed25519.PublicKey) (*OwnerReceiptVerifier, error) {
	if !owner.valid() || !jwsv1.ValidID(kid) || len(key) != ed25519.PublicKeySize {
		return nil, ErrOwnerReceiptKey
	}
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !slices.Equal(point.Bytes(), key) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, ErrOwnerReceiptKey
	}
	return &OwnerReceiptVerifier{owner: owner, phase: phase, kid: kid, key: slices.Clone(key)}, nil
}

// Sign records metadata after the owner has authenticated and executed the
// claimed read-only step. It grants no authority for a subsequent effect.
func (s *OwnerReceiptSigner) Sign(now time.Time, receipt OwnerReceipt) (string, error) {
	if s == nil || receipt.Slot.Owner != s.owner || receipt.Slot.Phase != s.phase {
		return "", ErrOwnerReceipt
	}
	claims, ok := receipt.claims(now)
	if !ok {
		return "", ErrOwnerReceipt
	}
	kind, _ := ownerReceiptDomains(s.phase)
	header, err := ownerReceiptSegment(ownerReceiptHeader{"Ed25519", s.kid, kind})
	if err != nil {
		return "", ErrOwnerReceipt
	}
	body, err := ownerReceiptSegment(claims)
	if err != nil {
		return "", ErrOwnerReceipt
	}
	input := header + "." + body
	encoding := base64.RawURLEncoding
	if len(input)+1+encoding.EncodedLen(ed25519.SignatureSize) > maxOwnerReceiptSize {
		return "", ErrOwnerReceipt
	}
	return input + "." + encoding.EncodeToString(ed25519.Sign(s.key, []byte(input))), nil
}

// Verify returns the digest of the authenticated metadata claims for the
// expected step. claimedAt must come from the journal entry for the exact
// expected claim nonce, independent of the receipt and of the owner reply.
// Derive expected MeasuredAt and ResultDigest from the complete typed reply.
func (v *OwnerReceiptVerifier) Verify(now, claimedAt time.Time, compact string, expected OwnerReceipt) ([sha256.Size]byte, error) {
	if v == nil || expected.Slot.Owner != v.owner || expected.Slot.Phase != v.phase || claimedAt.Before(expected.Slot.OpenedAt) ||
		claimedAt.After(expected.MeasuredAt) {
		return [sha256.Size]byte{}, ErrOwnerReceipt
	}
	want, ok := expected.claims(now)
	if !ok {
		return [sha256.Size]byte{}, ErrOwnerReceipt
	}
	var claims ownerReceiptClaims
	kind, outcomeDomain := ownerReceiptDomains(v.phase)
	proof, ok := jwsv1.DecodeBounded(compact, kind, maxOwnerReceiptSize, &claims)
	if !ok || proof.KeyID != v.kid || claims != want || !ed25519.Verify(v.key, proof.SigningInput, proof.Signature) {
		return [sha256.Size]byte{}, ErrOwnerReceipt
	}
	return sha256.Sum256(append([]byte(outcomeDomain), proof.Payload...)), nil
}

type ownerReceiptHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type ownerReceiptClaims struct {
	Version            int          `json:"sv"`
	OpeningScopeDigest string       `json:"opening_scope_digest"`
	OpeningNonce       string       `json:"opening_nonce"`
	Phase              ReceiptPhase `json:"phase"`
	Step               uint16       `json:"step"`
	Role               ReceiptRole  `json:"role"`
	Owner              string       `json:"iss"`
	Recipient          string       `json:"aud"`
	ClaimNonce         string       `json:"claim_nonce"`
	SelectorDigest     string       `json:"selector_digest"`
	InputDigest        string       `json:"input_digest"`
	ResultDigest       string       `json:"result_digest"`
	OpenedAtMS         int64        `json:"opened_at_ms"`
	MeasuredAt         string       `json:"measured_at"`
	DeadlineMS         int64        `json:"deadline_ms"`
}

func (r OwnerReceipt) claims(now time.Time) (ownerReceiptClaims, bool) {
	slot := r.Slot
	if (slot.Phase != ReceiptGuardPhase && !(slot.Phase == ReceiptProjectionMetadataPhase && projectionMetadataRoleAt(slot.Step, slot.Owner.Role))) ||
		slot.Step == 0 || !slot.Owner.valid() || !ownerhttp.ValidPeerURI(slot.Recipient) ||
		!jwsv1.ValidJTI(slot.OpeningNonce) || !jwsv1.ValidJTI(slot.ClaimNonce) ||
		!workloaddelivery.ValidMaterialDigest(slot.OpeningScopeDigest) || !workloaddelivery.ValidMaterialDigest(slot.SelectorDigest) ||
		!workloaddelivery.ValidMaterialDigest(slot.InputDigest) || !workloaddelivery.ValidMaterialDigest(r.ResultDigest) ||
		!validReceiptTime(slot.OpenedAt) || !validReceiptTime(slot.Deadline) || r.MeasuredAt.UTC().Year() > 9999 ||
		r.MeasuredAt.Before(slot.OpenedAt) || r.MeasuredAt.After(now) || !now.Before(slot.Deadline) ||
		slot.Deadline.Sub(slot.OpenedAt) > vaultkv.MaxOperationTime {
		return ownerReceiptClaims{}, false
	}
	return ownerReceiptClaims{
		Version: 1, OpeningScopeDigest: slot.OpeningScopeDigest, OpeningNonce: slot.OpeningNonce,
		Phase: slot.Phase, Step: slot.Step, Role: slot.Owner.Role, Owner: slot.Owner.Identity, Recipient: slot.Recipient,
		ClaimNonce: slot.ClaimNonce, SelectorDigest: slot.SelectorDigest, InputDigest: slot.InputDigest,
		// A PostgreSQL or Kubernetes measurement may distinguish observations
		// within one millisecond. Use a UTC string rather than a nanosecond
		// JSON number, which JCS cannot represent exactly at current epochs.
		ResultDigest: r.ResultDigest, OpenedAtMS: slot.OpenedAt.UnixMilli(), MeasuredAt: r.MeasuredAt.UTC().Format(time.RFC3339Nano),
		DeadlineMS: slot.Deadline.UnixMilli(),
	}, true
}

func ownerReceiptDomains(phase ReceiptPhase) (kind, outcome string) {
	if phase == ReceiptProjectionMetadataPhase {
		return projectionMetadataReceiptType, projectionMetadataOutcomeDomain
	}
	return ownerReceiptType, ownerOutcomeDomain
}

func validReceiptTime(value time.Time) bool {
	epoch := value.UnixMilli()
	return epoch > 0 && epoch <= jwsv1.MaxSafeEpoch && value.Equal(time.UnixMilli(epoch))
}

func ownerReceiptSegment(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canonical), nil
}

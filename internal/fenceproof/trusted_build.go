// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/gowebpki/jcs"
)

// TransitionType is the JWS purpose and replay namespace for trusted-build
// policy transition evidence.
const TransitionType = "iori-trusted-build-transition+jwt"

const transitionVersion = 2

var policyCoordinatePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// TransitionPolicy describes a published or proposed policy epoch. The base
// profile has empty ID, revision and digest. A previously published legacy
// policy may have no recorded digest.
type TransitionPolicy struct {
	ID         string `json:"id"`
	Revision   string `json:"revision"`
	Digest     string `json:"digest"`
	Generation int64  `json:"generation,string"`
}

// TransitionIntent contains the immutable coordinates from the authoritative
// Environment and its bound assignment. Integers encode as decimal strings in
// the canonical document to preserve exact int64 values.
type TransitionIntent struct {
	InstallationID               string           `json:"installationId"`
	Address                      Address          `json:"address"`
	PreviousPolicy               TransitionPolicy `json:"previousPolicy"`
	NextPolicy                   TransitionPolicy `json:"nextPolicy"`
	PreviousAssignmentGeneration int64            `json:"previousAssignmentGeneration,string"`
	SuccessorGeneration          int64            `json:"successorGeneration,string"`
	DesiredRevision              int64            `json:"desiredRevision,string"`
	TargetsDigest                string           `json:"protectedTargetsDigest"`
	ControllerSubjectID          string           `json:"controllerSubjectId"`
	AssignmentOperationID        string           `json:"assignmentOperationId"`
}

// Digest hashes the JCS representation under a dedicated domain. It covers
// both policy epochs and the exact successor assignment.
func (i TransitionIntent) Digest() (string, error) {
	if !jwsv1.ValidID(i.InstallationID) || !i.Address.valid() || !i.PreviousPolicy.valid(true) || !i.NextPolicy.valid(false) ||
		i.PreviousPolicy.Generation == math.MaxInt64 || i.NextPolicy.Generation != i.PreviousPolicy.Generation+1 ||
		i.PreviousAssignmentGeneration <= 0 || i.PreviousAssignmentGeneration == math.MaxInt64 ||
		i.SuccessorGeneration != i.PreviousAssignmentGeneration+1 || i.DesiredRevision < 0 ||
		!digestPattern.MatchString(i.TargetsDigest) || !jwsv1.ValidID(i.ControllerSubjectID) ||
		!jwsv1.ValidID(i.AssignmentOperationID) {
		return "", ErrEvidenceInvalid
	}
	raw, err := json.Marshal(i)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte("iori/trusted-build-transition-intent/v1\x00"), canonical...))), nil
}

func (p TransitionPolicy) valid(legacy bool) bool {
	if p.ID == "" && p.Revision == "" {
		return p.Digest == "" && p.Generation >= 0
	}
	return p.Generation > 0 && policyCoordinatePattern.MatchString(p.ID) && policyCoordinatePattern.MatchString(p.Revision) &&
		(digestPattern.MatchString(p.Digest) || legacy && p.Digest == "")
}

func (i TransitionIntent) scopedDigest(installation string, attempt Attempt) (string, error) {
	if i.InstallationID != installation || i.Address != attempt.Address || i.SuccessorGeneration != attempt.Generation ||
		i.DesiredRevision != attempt.Revision || i.TargetsDigest != attempt.TargetsDigest {
		return "", ErrEvidenceInvalid
	}
	return i.Digest()
}

func physicalOwner(kind string) bool {
	return kind == "workloads" || kind == "jobs"
}

func validTransitionScope(scope Scope) bool {
	return physicalOwner(scope.Kind) && scope.Mechanism == "fenced_at_owner" && jwsv1.ValidID(scope.TargetID)
}

func checkTransitionScopes(scopes []Scope) error {
	for _, scope := range scopes {
		if !validTransitionScope(scope) {
			return errors.New("trusted-build transition key requires an exact workload or Job owner scope")
		}
	}
	return nil
}

type transitionPayload struct {
	payload
	TransitionDigest string `json:"transitionDigest"`
}

// VerifiedTransition is the signed proof identity for one trusted-build
// transition target.
type VerifiedTransition = VerifiedProof

// TransitionVerifier holds an installation's explicit trusted-build owner key
// pins. Ordinary fence key configurations do not populate these pins.
type TransitionVerifier struct {
	installation string
	keys         *Verifier
}

// NewTransitionVerifier pins keys expressly authorized to sign physical
// trusted-build policy transition checkpoints for their exact targets.
func NewTransitionVerifier(installation, audience string, keys []TrustedKey) (*TransitionVerifier, error) {
	if !jwsv1.ValidID(installation) {
		return nil, errors.New("trusted-build transition verifier requires an installation")
	}
	for _, key := range keys {
		if err := checkTransitionScopes(key.Scopes); err != nil {
			return nil, err
		}
	}
	pins, err := NewVerifier(audience, keys)
	if err != nil {
		return nil, err
	}
	return &TransitionVerifier{installation: installation, keys: pins}, nil
}

// Verify checks a transition proof against the caller's authoritative intent,
// exact observation and physical owner key. It authenticates the signed
// checkpoint reference.
func (v *TransitionVerifier) Verify(raw string, now time.Time, intent TransitionIntent, attempt Attempt) (VerifiedTransition, error) {
	if v == nil || !validObservationBoundary(attempt.RequestedAt, attempt.ObservedAt, now.Add(5*time.Second)) {
		return VerifiedTransition{}, ErrEvidenceInvalid
	}
	digest, err := intent.scopedDigest(v.installation, attempt)
	if err != nil {
		return VerifiedTransition{}, err
	}
	return v.verifyDigest(raw, now, digest, attempt)
}

func (v *TransitionVerifier) verifyDigest(raw string, now time.Time, digest string, attempt Attempt) (VerifiedTransition, error) {
	if !validTransitionScope(attempt.scope()) {
		return VerifiedTransition{}, ErrEvidenceInvalid
	}
	var claims transitionPayload
	proof, ok := jwsv1.Decode(raw, TransitionType, &claims)
	if !ok || claims.TransitionDigest != digest {
		return VerifiedTransition{}, ErrEvidenceInvalid
	}
	verified, err := v.keys.verifyClaims(proof, claims.payload, transitionVersion, now, attempt)
	if err != nil {
		return VerifiedTransition{}, err
	}
	return VerifiedTransition{Verified: verified, Type: TransitionType, TransitionDigest: digest}, nil
}

// TransitionSigner signs observations using one installation's dedicated
// trusted-build transition configuration.
type TransitionSigner struct {
	installation string
	key          *Signer
}

// NewTransitionSigner configures a signer for explicit workload or Job owner
// scopes.
func NewTransitionSigner(installation, audience, issuer, kid string, private ed25519.PrivateKey, scopes []Scope) (*TransitionSigner, error) {
	if !jwsv1.ValidID(installation) {
		return nil, errors.New("trusted-build transition signer requires an installation")
	}
	if err := checkTransitionScopes(scopes); err != nil {
		return nil, err
	}
	key, err := NewSigner(audience, issuer, kid, private, scopes)
	if err != nil {
		return nil, err
	}
	return &TransitionSigner{installation: installation, key: key}, nil
}

// Sign authenticates a checkpoint the caller has already established durably
// for the bound intent. The physical fence and WAL checks belong to the owner.
func (s *TransitionSigner) Sign(now time.Time, intent TransitionIntent, measured Attempt) (string, error) {
	if s == nil || !validObservationBoundary(measured.RequestedAt, measured.ObservedAt, now) {
		return "", ErrEvidenceInvalid
	}
	digest, err := intent.scopedDigest(s.installation, measured)
	if err != nil {
		return "", err
	}
	if _, allowed := s.key.scopes[measured.scope()]; !allowed {
		return "", ErrEvidenceInvalid
	}
	claims := transitionPayload{payload: s.key.claims(transitionVersion, now, measured), TransitionDigest: digest}
	if !claims.matches(measured) || !claims.validTime(now, measured) {
		return "", ErrEvidenceInvalid
	}
	return s.key.signCompact(TransitionType, &claims.payload, &claims)
}

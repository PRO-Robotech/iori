// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import (
	"crypto/sha256"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const ProjectionMetadataPath = "/v1/scoped-effect-observation/projection-metadata"

type ProjectionMetadataConfig struct {
	Key        workloadfence.Key
	OwnerURI   string
	CallerURI  string
	CallerSPKI [sha256.Size]byte
	Reader     *workloadfence.ScopedObservationReader
	Claims     ClaimClient
	Openings   *workloadobservation.ObservationOpeningVerifier
	Signer     *workloadobservation.OwnerReceiptSigner
	Timeout    time.Duration
}

// NewProjectionMetadataHandler installs a single Plan peer and the four
// Effect steps in the two metadata brackets. Reader must use the installed
// Projection metadata late observation authority for the same owner slot.
func NewProjectionMetadataHandler(config ProjectionMetadataConfig) (http.Handler, error) {
	if config.Reader == nil {
		return nil, ErrConfig
	}
	return newProjectionMetadataHandler(config, config.Reader)
}

func newProjectionMetadataHandler(config ProjectionMetadataConfig, reader fenceReader) (*handler, error) {
	if config.CallerSPKI == ([sha256.Size]byte{}) || config.CallerURI == config.OwnerURI || config.Signer == nil ||
		!matchesProjectionMetadataOwner(config.Openings, config.OwnerURI, config.Signer) {
		return nil, ErrConfig
	}
	h, err := newHandler(Config{Key: config.Key, OwnerURI: config.OwnerURI,
		Callers: []Caller{{PeerURI: config.CallerURI, Steps: projectionMetadataEffectSteps()}},
		Claims:  config.Claims, Openings: config.Openings, Signer: config.Signer, Timeout: config.Timeout,
	}, reader)
	if err != nil {
		return nil, err
	}
	h.path = ProjectionMetadataPath
	h.callerSPKI = config.CallerSPKI
	return h, nil
}

func projectionMetadataEffectSteps() []uint16 { return []uint16{1, 3, 5, 7} }

func matchesProjectionMetadataOwner(openings *workloadobservation.ObservationOpeningVerifier, ownerURI string,
	signer *workloadobservation.OwnerReceiptSigner,
) bool {
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: ownerURI}
	for _, step := range projectionMetadataEffectSteps() {
		if expected, ok := openings.ProjectionMetadataStepOwner(step); !ok || expected != owner ||
			(signer != nil && !openings.MatchesProjectionMetadataReceiptSigner(step, signer)) {
			return false
		}
	}
	return true
}

// ProjectionMetadataSelectorDigest binds the installed physical fence to one
// specific Effect step in the metadata phase.
func ProjectionMetadataSelectorDigest(key workloadfence.Key, target workloadobservation.ObservationTarget, step uint16) (string, error) {
	selection, err := SelectionFor(key, target)
	if err != nil {
		return "", err
	}
	return selection.selectorDigest(true, step)
}

func (s Selection) selectorDigest(metadata bool, step uint16) (string, error) {
	if !metadata {
		return s.Digest()
	}
	if !s.valid() || !slices.Contains(projectionMetadataEffectSteps(), step) {
		return "", errPacket
	}
	return packetDigest("iori-projection-metadata-effect-selector/v1\x00", struct {
		Step      uint16    `json:"step"`
		Selection Selection `json:"selection"`
	}{step, s})
}

func verifyOpening(verifier *workloadobservation.ObservationOpeningVerifier, metadata bool, now time.Time, compact string,
	owner workloadobservation.ReceiptOwner, step uint16, selector string,
) (workloadobservation.VerifiedObservationOpening, error) {
	if metadata {
		return verifier.VerifyProjectionMetadata(now, compact, owner, step, selector)
	}
	return verifier.Verify(now, compact, owner, step, selector)
}

func verifyReservation(verifier *workloadobservation.ObservationOpeningVerifier, metadata bool, now time.Time, compact string,
	opening workloadobservation.VerifiedObservationOpening,
) (workloadobservation.ReservedObservationStep, error) {
	if metadata {
		return verifier.VerifyProjectionMetadataReservation(now, compact, opening)
	}
	return verifier.VerifyReservation(now, compact, opening)
}

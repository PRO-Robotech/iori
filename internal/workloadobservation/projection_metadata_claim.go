// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// ProjectionMetadataACLSelector binds the native applied ACL read to both
// the exact signed target and the original Projection metadata request.
func ProjectionMetadataACLSelector(target ObservationTarget, requestDigest string) (string, error) {
	if ProjectionMetadataProofDigest(requestDigest) == "" {
		return "", ErrObservationOpening
	}
	encoded, err := json.Marshal(struct {
		Target  ObservationTarget
		Request string
	}{target, requestDigest})
	if err != nil {
		return "", ErrObservationOpening
	}
	return openingMaterialDigest(sha256.Sum256(append([]byte("iori-projection-metadata-acl-selector/v1\x00"), encoded...))), nil
}

// ConfirmProjectionMetadataEffect reserves the one live target check that
// follows a physical Effect sample. Other roles have separate protocols.
func (v *ObservationOpeningVerifier) ConfirmProjectionMetadataEffect(ctx context.Context, journal ObservationConfirmationJournal,
	now time.Time, signed string, opening VerifiedObservationOpening) error {
	if journal == nil || opening.Owner().Role != ReceiptEffectRole {
		return ErrObservationReservation
	}
	return v.applyReservation(ctx, now, ReceiptProjectionMetadataPhase, projectionMetadataReservationType, signed, opening, journal.Confirm)
}

// AcceptProjectionMetadataEffect is called after the confirmed Effect check,
// under the current installed profile and the original signed deadline.
func (v *ObservationOpeningVerifier) AcceptProjectionMetadataEffect(ctx context.Context, journal ObservationAcceptanceJournal,
	now time.Time, signed string, opening VerifiedObservationOpening) error {
	if journal == nil || opening.Owner().Role != ReceiptEffectRole {
		return ErrObservationReservation
	}
	return v.applyReservation(ctx, now, ReceiptProjectionMetadataPhase, projectionMetadataReservationType, signed, opening, journal.AcceptConfirmation)
}

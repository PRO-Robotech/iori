// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const MaxCNPGQualificationEvidenceSize = cnpgQualificationEvidenceLimit

// EncodeCNPGQualifiedOrderApproval emits the exact portable qualification
// artifact understood by the public-key-only installer.
func EncodeCNPGQualifiedOrderApproval(result CNPGQualifiedOrderApproval) ([]byte, error) {
	return encodeCNPGQualification(result, MaxCNPGQualificationEvidenceSize)
}

func DecodeCNPGQualifiedOrderApproval(raw []byte) (CNPGQualifiedOrderApproval, error) {
	var result CNPGQualifiedOrderApproval
	if len(raw) == 0 || len(raw) > MaxCNPGQualificationEvidenceSize || !jwsv1.DecodeCanonical(raw, &result) {
		return CNPGQualifiedOrderApproval{}, dborderowner.ErrInvalid
	}
	return result, nil
}

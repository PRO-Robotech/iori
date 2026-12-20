// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func validJobMigrationReceipt(data workloadPlanData) bool {
	if data.DirectDelivery == nil || data.DirectDelivery.JobMigration.IsZero() {
		return data.JobMigrationApproval == nil
	}
	if len(data.JobMigrationApproval) == 0 || len(data.JobMigrationApproval) > workloaddelivery.MaxJobMigrationApprovalBytes {
		return false
	}
	var envelope struct {
		Approval  string `json:"approval"`
		Signature []byte `json:"signature"`
	}
	return jwsv1.DecodeCanonical(data.JobMigrationApproval, &envelope) && envelope.Approval != "" &&
		len(envelope.Signature) == ed25519.SignatureSize
}

// SetProtectedJobMigrationApproval embeds one signed human permit in the
// existing durable Job profile. The material and launch digests must already
// describe the migration selection. A saved different permit is a conflict.
func SetProtectedJobMigrationApproval(raw []byte, selection workloaddelivery.JobMigrationSelection,
	receipt json.RawMessage, materialDigest, launchDigest string,
) (json.RawMessage, error) {
	data, _, err := decodeWorkloadPlanData(raw, "", true)
	if err != nil || data.DirectDelivery == nil || data.DirectDelivery.FederationTokenAudience == "" ||
		!selection.Valid() || !workloaddelivery.ValidMaterialDigest(materialDigest) || !workloaddelivery.ValidMaterialDigest(launchDigest) {
		return nil, errMalformedEvidence
	}
	if !data.DirectDelivery.JobMigration.IsZero() &&
		(data.DirectDelivery.JobMigration != selection || !bytes.Equal(data.JobMigrationApproval, receipt) ||
			data.DirectDelivery.MaterialDigest != materialDigest || data.LaunchPlanDigest != launchDigest) {
		return nil, ErrWorkloadPlanConflict
	}
	data.DirectDelivery.JobMigration, data.DirectDelivery.MaterialDigest = selection, materialDigest
	data.JobMigrationApproval, data.LaunchPlanDigest = receipt, launchDigest
	if !validJobMigrationReceipt(data) {
		return nil, errMalformedEvidence
	}
	out, err := json.Marshal(data)
	if err != nil {
		return nil, errMalformedEvidence
	}
	return jcs.Transform(out)
}

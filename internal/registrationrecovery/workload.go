// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registrationrecovery

import (
	"github.com/PRO-Robotech/corelib/ids"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	// No step requests only the initial service account claim.
	Federation = "federation"
	// Issuance reads the outcome of an already submitted key operation.
	Issuance = "issuance"
)

func ValidStep(in *ioriv1.RecoverRegistrationInput) bool {
	if in == nil {
		return false
	}
	if in.ServiceAccountId != nil || in.ServiceAccountOperationId != nil {
		return in.GetClaimWorkload() && in.GetWorkloadStep() == Federation &&
			ids.IsValid(in.GetServiceAccountId(), "sva") && ids.IsValid(in.GetServiceAccountOperationId(), "iop")
	}
	return in.WorkloadStep == nil || (in.GetClaimWorkload() && (in.GetWorkloadStep() == Federation || in.GetWorkloadStep() == Issuance))
}

// MatchesKnownAccount prevents an observer or a response from replacing a
// durable ticket even if the new account happens to have the same name.
func MatchesKnownAccount(in *ioriv1.RecoverRegistrationInput, observed *ioriv1.RegistrationWorkloadObservation) bool {
	return in.ServiceAccountId == nil || (in.GetServiceAccountId() == observed.GetServiceAccountId() &&
		in.GetServiceAccountOperationId() == observed.GetServiceAccountOperationId())
}

// ValidObservation rejects partial receipts and data for an unrelated step.
// A read of historical issuance can never grant permission to submit.
func ValidObservation(step string, observed *ioriv1.RegistrationWorkloadObservation, claimed bool) bool {
	if step == "" {
		return observed == nil
	}
	if !ids.IsValid(observed.GetServiceAccountId(), "sva") || !ids.IsValid(observed.GetServiceAccountOperationId(), "iop") {
		return false
	}
	switch step {
	case Federation:
		return observed.ClientId == nil && observed.KanameOperationId == nil
	case Issuance:
		return !claimed && ids.IsValid(observed.GetClientId(), "soc") && ids.IsValid(observed.GetKanameOperationId(), "iop") &&
			observed.GetKanameOperationId() != observed.GetServiceAccountOperationId()
	}
	return false
}

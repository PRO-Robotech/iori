// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import "time"

const policyColumns = `base_policy_generation, trusted_policy_generation, trusted_policy_id, trusted_policy_revision, trusted_policy_digest, activation_bundle_digest`

type postgresPolicy struct {
	base, trusted        *int64
	id, revision, digest *string
	manifest             *string
	activation           *string
	until                *time.Time
}

func postgresPolicyArgs(admission PolicyAdmission) []any {
	var activation any
	if admission.ActivationBundleDigest != "" {
		activation = admission.ActivationBundleDigest
	}
	if !admission.Trusted() {
		return []any{admission.PolicyGeneration, nil, nil, nil, nil, activation}
	}
	return []any{nil, admission.PolicyGeneration, admission.PolicyID, admission.PolicyRevision, admission.PolicyDigest, activation}
}

func (p postgresPolicy) admission(gate Gate) (PolicyAdmission, error) {
	admission := PolicyAdmission{Gate: gate}
	if p.activation != nil {
		if !digestPattern.MatchString(*p.activation) {
			return PolicyAdmission{}, ErrUnavailable
		}
		admission.ActivationBundleDigest = *p.activation
	}
	if p.trusted == nil && p.id == nil && p.revision == nil && p.digest == nil && p.manifest == nil && p.until == nil {
		if p.base == nil {
			if p.activation != nil {
				return PolicyAdmission{}, ErrUnavailable
			}
			return PolicyAdmission{}, nil
		}
		admission.PolicyGeneration = *p.base
		if !admission.matches(gate) {
			return PolicyAdmission{}, ErrUnavailable
		}
		return admission, nil
	}
	if p.base != nil || p.trusted == nil || p.id == nil || p.revision == nil || p.digest == nil || *p.id == "" ||
		gate.Open != (p.manifest != nil && p.until != nil) {
		return PolicyAdmission{}, ErrUnavailable
	}
	admission.PolicyGeneration, admission.PolicyID, admission.PolicyRevision, admission.PolicyDigest = *p.trusted, *p.id, *p.revision, *p.digest
	if gate.Open {
		admission.ManifestDigest, admission.UsableUntil = *p.manifest, p.until.UTC()
	} else if p.manifest != nil || p.until != nil {
		return PolicyAdmission{}, ErrUnavailable
	}
	if !admission.matches(gate) {
		return PolicyAdmission{}, ErrUnavailable
	}
	return admission, nil
}

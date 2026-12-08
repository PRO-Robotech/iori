// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import "time"

const policyColumns = `base_policy_generation, trusted_policy_generation, trusted_policy_id, trusted_policy_revision, trusted_policy_digest`

type postgresPolicy struct {
	base, trusted        *int64
	id, revision, digest *string
	manifest             *string
	until                *time.Time
}

func postgresPolicyArgs(admission PolicyAdmission) []any {
	if !admission.Trusted() {
		return []any{admission.PolicyGeneration, nil, nil, nil, nil}
	}
	return []any{nil, admission.PolicyGeneration, admission.PolicyID, admission.PolicyRevision, admission.PolicyDigest}
}

func (p postgresPolicy) admission(gate Gate) (PolicyAdmission, error) {
	if p.trusted == nil && p.id == nil && p.revision == nil && p.digest == nil && p.manifest == nil && p.until == nil {
		if p.base == nil {
			return PolicyAdmission{}, nil
		}
		admission := PolicyAdmission{Gate: gate, PolicyGeneration: *p.base}
		if !admission.matches(gate) {
			return PolicyAdmission{}, ErrUnavailable
		}
		return admission, nil
	}
	if p.base != nil || p.trusted == nil || p.id == nil || p.revision == nil || p.digest == nil || *p.id == "" ||
		gate.Open != (p.manifest != nil && p.until != nil) {
		return PolicyAdmission{}, ErrUnavailable
	}
	admission := PolicyAdmission{Gate: gate, PolicyGeneration: *p.trusted, PolicyID: *p.id, PolicyRevision: *p.revision, PolicyDigest: *p.digest}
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import "maps"

// IssuerTarget returns an isolated copy of the authorized workload inputs.
// The issuer owner derives all names, trust settings and the permitted DNS
// suffix from its own installed profile.
func (p *ManagedHTTPSRoute) IssuerTarget() ManagedHTTPSTarget {
	if p == nil {
		return ManagedHTTPSTarget{}
	}
	target := p.target
	target.Selector = maps.Clone(target.Selector)
	return target
}

// IssuerProfile is a value copy of the installed pins. Both participants
// include it in the exchange digest without accepting pins from the wire.
func (p *ManagedHTTPSRoute) IssuerProfile() ManagedHTTPSProfile {
	if p == nil {
		return ManagedHTTPSProfile{}
	}
	return p.profile
}

// Valid checks only installation-owned pins. The target is verified separately.
func (p ManagedHTTPSProfile) Valid() bool { return p.valid() }

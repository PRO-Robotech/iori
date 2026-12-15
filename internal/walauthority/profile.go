// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

// Profile scopes a WAL admission to its installed failure-domain policy.
// An omitted profile retains the production policy.
type Profile string

const (
	ProfileProduction     Profile = "production"
	ProfileKindSingleNode Profile = "kind-single-node"
)

// Valid reports whether the profile is supported.
func (p Profile) Valid() bool {
	return p == "" || p == ProfileProduction || p == ProfileKindSingleNode
}

// Matches compares installed and declared profiles, with the production default.
func (p Profile) Matches(declared Profile) bool {
	return p.Valid() && declared.Valid() && (p == ProfileKindSingleNode) == (declared == ProfileKindSingleNode)
}

func (p Profile) allowsStandby(remote bool) bool {
	return p.Valid() && remote == (p != ProfileKindSingleNode)
}

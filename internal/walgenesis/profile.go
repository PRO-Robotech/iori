// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import "crypto/ed25519"

type Profile string

const (
	ProfileProduction     Profile = "production"
	ProfileKindSingleNode Profile = "kind-single-node"
)

// SigningDomain returns the domain prefix for an explicit attestation profile.
// A caller must use its trusted expected profile when verifying a signature.
func (p Profile) SigningDomain() string {
	switch p {
	case ProfileProduction:
		return "iori.wal.genesis-attestation.production.v1\x00"
	case ProfileKindSingleNode:
		return "iori.wal.genesis-attestation.kind-single-node.v1\x00"
	default:
		return ""
	}
}

func expectedProfile(profile Profile) Profile {
	if profile == "" {
		return ProfileProduction
	}
	return profile
}

// KindPin is the installed lab scope, supplied independently of the signed
// attestation. Its Node UID is shared by the two distinct PostgreSQL Pods.
type KindPin struct {
	AdmissionUID   string
	CNPGClusterUID string
	NodeUID        string
}

func (p KindPin) valid() bool {
	return validUID(p.AdmissionUID) && validUID(p.CNPGClusterUID) && validUID(p.NodeUID)
}

type profileTrust struct {
	profile Profile
	key     ed25519.PublicKey
	kindPin KindPin
}

func (c Config) profileTrust() (profileTrust, bool) {
	profile := expectedProfile(c.Profile)
	switch profile {
	case ProfileProduction:
		if c.KindPin != (KindPin{}) || len(c.KindWitnessKey) != 0 || len(c.ProductionWitnessKey) != ed25519.PublicKeySize {
			return profileTrust{}, false
		}
		return profileTrust{profile: profile, key: c.ProductionWitnessKey}, true
	case ProfileKindSingleNode:
		if !c.KindPin.valid() || len(c.ProductionWitnessKey) != 0 || len(c.KindWitnessKey) != ed25519.PublicKeySize {
			return profileTrust{}, false
		}
		return profileTrust{profile: profile, key: c.KindWitnessKey, kindPin: c.KindPin}, true
	default:
		return profileTrust{}, false
	}
}

func (t profileTrust) matches(claim Attestation) bool {
	if t.profile != claim.Profile {
		return false
	}
	if t.profile != ProfileKindSingleNode {
		return t.profile == ProfileProduction
	}
	return claim.Record.UID == t.kindPin.AdmissionUID && claim.Topology.ClusterUID == t.kindPin.CNPGClusterUID &&
		claim.PrimaryStorage.NodeUID == t.kindPin.NodeUID && claim.StandbyStorage.NodeUID == t.kindPin.NodeUID
}

func (a Attestation) validPlacement() bool {
	switch a.Profile {
	case ProfileProduction:
		return a.PrimaryStorage.NodeUID != a.StandbyStorage.NodeUID && a.Placement.valid()
	case ProfileKindSingleNode:
		return a.PrimaryStorage.NodeUID == a.StandbyStorage.NodeUID && a.Placement == (Placement{})
	default:
		return false
	}
}

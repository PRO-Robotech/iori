// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import "encoding/json"

// EncodeInitialAdmissionRecord encodes the native generation-one spec using the
// profile as declared by the closed record.
func EncodeInitialAdmissionRecord(admission Admission) ([]byte, error) {
	if !wireID.MatchString(admission.InstallationID) || admission.Revision != 0 ||
		admission.Generation != 1 || !admission.validGrantFor(admission.Profile) {
		return nil, errInvalidConfig
	}
	if admission.Profile == ProfileKindSingleNode {
		if !genesisIntakeIdentity.MatchString(admission.GenesisIntakeIdentity) {
			return nil, errInvalidConfig
		}
	} else if admission.GenesisIntakeIdentity != "" {
		return nil, errInvalidConfig
	}
	primary, standby := wirePrimary(admission.Primary), etcdStandby(admission.Standby)
	return json.Marshal(etcdAdmissionRecord{
		Version: wireVersion, InstallationID: admission.InstallationID, Profile: admission.Profile,
		Generation: "1", Active: true, Primary: &primary,
		PrimaryPeerIdentity: admission.PrimaryPeerIdentity, Standby: &standby,
		GenesisIntakeIdentity: admission.GenesisIntakeIdentity,
	})
}

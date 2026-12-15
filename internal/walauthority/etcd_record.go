// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"encoding/json"
	"regexp"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/store"
)

var genesisIntakeIdentity = regexp.MustCompile(`^[a-f0-9]{64}$`)

type etcdStandby struct {
	ApplicationName string       `json:"applicationName"`
	Channel         string       `json:"channel"`
	PeerIdentity    PeerIdentity `json:"peerIdentity"`
	Remote          bool         `json:"remote"`
}

func (s *etcdStandby) UnmarshalJSON(raw []byte) error {
	type fields etcdStandby
	return decodeObject(raw, (*fields)(s), "applicationName", "channel", "peerIdentity", "remote")
}

type etcdAdmissionRecord struct {
	Version               int          `json:"version"`
	InstallationID        string       `json:"installationId"`
	Profile               Profile      `json:"profile,omitempty"`
	Generation            string       `json:"generation"`
	Active                bool         `json:"active"`
	Primary               *wirePrimary `json:"primary,omitempty"`
	PrimaryPeerIdentity   PeerIdentity `json:"primaryPeerIdentity,omitempty"`
	Standby               *etcdStandby `json:"standby,omitempty"`
	GenesisIntakeIdentity string       `json:"genesisIntakeIdentity,omitempty"`
}

// DecodeAdmissionRecord validates the production admission record.
func DecodeAdmissionRecord(raw []byte, installationID string) (Admission, bool) {
	return DecodeAdmissionRecordForProfile(raw, installationID, ProfileProduction)
}

// DecodeAdmissionRecordForProfile validates a record for the installed profile.
func DecodeAdmissionRecordForProfile(raw []byte, installationID string, profile Profile) (Admission, bool) {
	var envelope struct {
		Active                bool            `json:"active"`
		Profile               json.RawMessage `json:"profile"`
		GenesisIntakeIdentity json.RawMessage `json:"genesisIntakeIdentity"`
	}
	if !profile.Valid() || len(raw) > maxEtcdRecordBytes || !utf8.Valid(raw) || json.Unmarshal(raw, &envelope) != nil {
		return Admission{}, false
	}
	keys := []string{"version", "installationId", "generation", "active"}
	hasProfile := len(envelope.Profile) != 0
	if hasProfile {
		keys = append(keys, "profile")
	}
	if envelope.Active {
		keys = append(keys, "primary", "primaryPeerIdentity", "standby")
	}
	hasGenesisIntake := len(envelope.GenesisIntakeIdentity) != 0
	if hasGenesisIntake {
		keys = append(keys, "genesisIntakeIdentity")
	}
	var record etcdAdmissionRecord
	if decodeObject(raw, &record, keys...) != nil || record.Version != wireVersion || record.InstallationID != installationID ||
		(hasProfile && record.Profile == "") || !profile.Matches(record.Profile) {
		return Admission{}, false
	}
	admission := Admission{
		InstallationID: installationID, Profile: record.Profile, Generation: decimalID(record.Generation), Active: record.Active,
		GenesisIntakeIdentity: record.GenesisIntakeIdentity,
	}
	if hasGenesisIntake && (profile != ProfileKindSingleNode || admission.Generation == 0 ||
		!genesisIntakeIdentity.MatchString(record.GenesisIntakeIdentity)) {
		return Admission{}, false
	}
	if !record.Active {
		return admission, admission.Generation != 0 || record.Generation == "0"
	}
	admission.Primary = store.Primary(*record.Primary)
	admission.PrimaryPeerIdentity = record.PrimaryPeerIdentity
	admission.Standby = StandbyAdmission(*record.Standby)
	return admission, admission.validGrantFor(profile)
}

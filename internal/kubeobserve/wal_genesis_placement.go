// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	kindWALPlacementAnnotation    = "iori.pro-robotech.io/wal-genesis-placement"
	kindWALAdmissionUIDAnnotation = "iori.pro-robotech.io/wal-genesis-admission-uid"
)

// KindWALPlacement is the original enrollment written atomically with WAL
// admission. Pod addresses may change, but the enrolled identities may not.
type KindWALPlacement struct {
	Topology  walauthority.CNPGTopology      `json:"topology"`
	Placement walauthority.KindCNPGPlacement `json:"placement"`
}

func (k KindWALPlacement) valid(a walauthority.Admission, namespace string) bool {
	t, p := k.Topology, k.Placement
	if !t.Valid() || !p.Valid() || t.Namespace != namespace || t.ClusterName != a.Primary.NodeName ||
		t.Primary.PodName != t.ClusterName+"-1" || t.Standby.PodName != t.ClusterName+"-2" ||
		t.Primary.PeerIdentity != a.PrimaryPeerIdentity || t.Standby.PeerIdentity != a.Standby.PeerIdentity ||
		t.Primary.PodIP.String() != a.Primary.ServerAddress || t.Standby.PodName != a.Standby.ApplicationName {
		return false
	}
	seen := map[string]bool{t.ClusterUID: true, t.Primary.PodUID: true, t.Standby.PodUID: true}
	for _, uid := range []string{p.NodeUID, p.Primary.ClaimUID, p.Primary.VolumeUID, p.Standby.ClaimUID, p.Standby.VolumeUID} {
		if seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func (i KindWALGenesisInventory) Enrollment() KindWALPlacement {
	volume := func(s KindWALGenesisStorage) walauthority.KindCNPGVolume {
		return walauthority.KindCNPGVolume{ClaimUID: s.ClaimUID, VolumeName: s.VolumeName, VolumeUID: s.VolumeUID}
	}
	return KindWALPlacement{Topology: i.Topology, Placement: walauthority.KindCNPGPlacement{
		NodeName: i.Primary.NodeName, NodeUID: i.Primary.NodeUID, Primary: volume(i.Primary), Standby: volume(i.Standby),
	}}
}

// PublishInitialKindWALAdmission records the enrollment in the existing
// generation-zero CAS. The enrollment describes the same proven WAL peers.
func PublishInitialKindWALAdmission(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	candidate walauthority.Admission, templateIdentity string, placement KindWALPlacement,
) (ResourceVersion, error) {
	if cfg.Profile != walauthority.ProfileKindSingleNode || !publishedGenesisIntake.MatchString(templateIdentity) {
		return "", ErrInvalidConfig
	}
	return publishInitialWALAdmission(ctx, cfg, expected, candidate, templateIdentity, &placement)
}

// ReadPublishedKindWALPlacement verifies the original publication and recovers
// its enrollment. It never enrolls replacement objects on restart.
func ReadPublishedKindWALPlacement(ctx context.Context, cfg WALAdmissionConfig, expected ClosedWALBootstrap,
	intakeIdentity, templateIdentity string,
) (KindWALPlacement, ResourceVersion, error) {
	state, err := readPublishedKindWALGenesis(ctx, cfg, expected, intakeIdentity)
	if err != nil {
		return KindWALPlacement{}, "", err
	}
	if !kindHelmGenesisObject(state.labels, state.annotations, cfg.Namespace, templateIdentity) ||
		state.annotations[kindWALAdmissionUIDAnnotation] != cfg.UID {
		return KindWALPlacement{}, "", ErrInvalidResponse
	}
	raw := state.annotations[kindWALPlacementAnnotation]
	var placement KindWALPlacement
	if len(raw) > 4096 || json.Unmarshal([]byte(raw), &placement) != nil || !placement.valid(state.admission, cfg.Namespace) {
		return KindWALPlacement{}, "", ErrInvalidResponse
	}
	canonical, err := json.Marshal(placement)
	if err != nil || raw != string(canonical) {
		return KindWALPlacement{}, "", ErrInvalidResponse
	}
	return placement, state.version, nil
}

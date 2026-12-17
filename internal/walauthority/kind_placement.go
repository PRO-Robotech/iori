// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"strings"
)

// KindCNPGPlacement is the immutable identity of the node and both data
// volumes seen during installation. The claim name is the enrolled Pod name.
type KindCNPGPlacement struct {
	NodeName string         `json:"nodeName"`
	NodeUID  string         `json:"nodeUid"`
	Primary  KindCNPGVolume `json:"primary"`
	Standby  KindCNPGVolume `json:"standby"`
}

type KindCNPGVolume struct {
	ClaimUID   string `json:"claimUid"`
	VolumeName string `json:"volumeName"`
	VolumeUID  string `json:"volumeUid"`
}

func (p KindCNPGPlacement) Valid() bool {
	if len(p.NodeName) > 253 || p.Primary.VolumeName != "pvc-"+p.Primary.ClaimUID ||
		p.Standby.VolumeName != "pvc-"+p.Standby.ClaimUID {
		return false
	}
	for part := range strings.SplitSeq(p.NodeName, ".") {
		if !cnpgDNSLabel.MatchString(part) {
			return false
		}
	}
	seen := make(map[string]bool, 5)
	for _, uid := range []string{p.NodeUID, p.Primary.ClaimUID, p.Primary.VolumeUID, p.Standby.ClaimUID, p.Standby.VolumeUID} {
		if !validCNPGUID(uid) || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

// KindCNPGObservation is compared on both sides of a physical stream sample.
// Resource versions are opaque. No object may change while taking the sample.
type KindCNPGObservation struct {
	CNPGTopologyObservation
	NodeVersion                               string
	PrimaryClaimVersion, PrimaryVolumeVersion string
	StandbyClaimVersion, StandbyVolumeVersion string
}

func (v KindCNPGObservation) complete() bool {
	return v.ClusterVersion != "" && v.PrimaryVersion != "" && v.StandbyVersion != "" && v.NodeVersion != "" &&
		v.PrimaryClaimVersion != "" && v.PrimaryVolumeVersion != "" && v.StandbyClaimVersion != "" && v.StandbyVolumeVersion != ""
}

// KindCNPGTopologyReader can resolve new transport addresses only for the
// originally admitted objects and their exact storage on the same Kind node.
type KindCNPGTopologyReader interface {
	CNPGTopologyReader
	ResolveKindCNPGTopology(context.Context, CNPGTopology, KindCNPGPlacement) (CNPGTopology, KindCNPGObservation, error)
}

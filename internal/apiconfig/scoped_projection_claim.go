// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedObservationProjectionConfig struct {
	Profile       apigrpc.ControllerProfile `json:"profile"`
	PeerKeySHA256 string                    `json:"peerKeySha256"`
}

func (s scopedObservationSlot) loadProjectionClaim(ctx context.Context, loaded apiruntime.Config,
	openings *workloadobservation.ObservationOpeningVerifier,
) (*apigrpc.ScopedProjectionSlot, error) {
	installed := s.Projection
	if installed == nil {
		if s.Guard != nil && s.Guard.PodStep != 0 {
			return nil, errors.New("scoped Guard Pod step requires its installed Projection authority")
		}
		return nil, nil
	}
	layout, ok := openings.DeploymentOpeningLayout()
	if !ok || s.Guard == nil || s.Guard.PodStep != int(layout.Pod) || s.Plan == nil || s.ProfileClaim == nil ||
		s.OwnerURI != layout.Owners.Effect.Identity || s.Plan.OwnerURI != layout.Owners.Plan.Identity ||
		s.ProfileClaim.OwnerURI != layout.Owners.Profile.Identity {
		return nil, errors.New("scoped Projection requires the complete Deployment observation graph and its enrolled peers")
	}
	profile := installed.Profile
	if profile.PeerURI == s.Profile.PeerURI || profile.PeerURI == s.Guard.Profile.PeerURI ||
		profile.PeerURI == s.Plan.PeerURI || profile.PeerURI == s.ProfileClaim.PeerURI ||
		profile.PeerURI == s.Opening.IssuerURI || profile.PeerURI == layout.Owners.Projection.Identity ||
		profile.ClientID == s.Profile.ClientID || profile.ClientID == s.Guard.Profile.ClientID {
		return nil, errors.New("scoped Projection requires a separate TLS peer and OAuth client")
	}
	pin, err := ownerFingerprint(installed.PeerKeySHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return nil, errors.New("scoped Projection requires an exact TLS public key pin")
	}
	if err := checkScopedObservationProfile(ctx, loaded, profile, s.Target); err != nil {
		return nil, err
	}
	return &apigrpc.ScopedProjectionSlot{
		Profile: profile, OwnerURI: layout.Owners.Projection.Identity, PeerKeySHA256: pin,
		Early: layout.BeforeProjection.Projection, Late: layout.AfterProjection.Projection,
		EarlyEffect: layout.BeforeFence, LatePod: layout.Pod,
	}, nil
}

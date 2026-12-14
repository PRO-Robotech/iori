// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedObservationGuardConfig struct {
	Profile       apigrpc.ControllerProfile `json:"profile"`
	EffectOwnerID string                    `json:"effectOwnerId"`
	KVMount       string                    `json:"kvMount"`
	VaultAudience string                    `json:"vaultAudience"`
	Proof         scopedGuardProofConfig    `json:"proof"`
	PodStep       int                       `json:"podStep,omitempty"`
}

type scopedGuardProofConfig struct {
	ProfileID     string       `json:"profileId"`
	ProfileDigest string       `json:"profileDigest"`
	Audience      string       `json:"audience"`
	Key           VaultRoleKey `json:"key"`
}

func (s scopedObservationSlot) loadGuard(ctx context.Context, loaded apiruntime.Config,
	trust workloadobservation.ObservationOpeningTrust, journal workloadobservation.GuardObservationJournal, slots uint8,
) (apiserver.ScopedObservationGuard, error) {
	guard := s.Guard
	if guard == nil {
		return apiserver.ScopedObservationGuard{}, errors.New("missing scoped Guard configuration")
	}
	profile := guard.Profile
	if profile.PeerURI != s.Opening.CoordinatorURI || profile.PeerURI == s.Profile.PeerURI ||
		profile.ClientID == s.Profile.ClientID || profile.PeerURI == trust.Issuer || profile.PeerURI == s.OwnerURI ||
		!jwsv1.ValidID(guard.EffectOwnerID) || guard.VaultAudience == loaded.PrivateKaname.Audience {
		return apiserver.ScopedObservationGuard{}, errors.New("scoped Guard requires its own private TLS and Kaname client profile")
	}
	if err := checkScopedObservationProfile(ctx, loaded, profile, s.Target); err != nil {
		return apiserver.ScopedObservationGuard{}, err
	}
	if guard.PodStep < 0 || guard.PodStep > walauthority.MaxObservationSteps {
		return apiserver.ScopedObservationGuard{}, errors.New("invalid scoped Pod step")
	}
	if guard.PodStep != 0 {
		if s.Plan == nil || s.ProfileClaim == nil || guard.PodStep > len(s.Opening.Steps) {
			return apiserver.ScopedObservationGuard{}, errors.New("scoped Pod requires Plan and Profile observation")
		}
		step := s.Opening.Steps[guard.PodStep-1]
		if workloadobservation.ReceiptRole(step.Role) != workloadobservation.ReceiptGuardRole {
			return apiserver.ScopedObservationGuard{}, errors.New("scoped Pod step must belong to the Guard")
		}
	}
	endpoint := loaded.Vault.Transport.Endpoint
	endpoint.KVMount = guard.KVMount
	key, err := decodeProofKey(guard.Proof.Key.PublicKey)
	if err != nil {
		return apiserver.ScopedObservationGuard{}, err
	}
	scope := trust.Scope
	verifier, err := workloadgrant.NewVerifier(workloadgrant.Config{
		InstallationID: loaded.Vault.InstallationID, ClusterID: scope.ClusterID, ProfileID: guard.Proof.ProfileID,
		ProfileDigest: guard.Proof.ProfileDigest, Audience: guard.Proof.Audience, OAuthIssuer: loaded.PrivateKaname.Issuer,
		VaultAudience: guard.VaultAudience, Endpoint: endpoint,
	}, vaultgrant.RoleKey{Issuer: guard.Proof.Key.Issuer, KeyID: guard.Proof.Key.KeyID, Key: key})
	if err != nil {
		return apiserver.ScopedObservationGuard{}, err
	}
	fence := workloadfence.Key{InstallationID: loaded.Vault.InstallationID, OwnerID: guard.EffectOwnerID,
		TargetID: scope.WorkloadTargetID, Address: scope.Address}
	owners := make([]workloadobservation.ReceiptOwner, len(s.Opening.Steps))
	for i, step := range s.Opening.Steps {
		owners[i] = workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptRole(step.Role), Identity: step.OwnerURI}
	}
	return apiserver.ScopedObservationGuard{
		SlotID: s.ID, Profile: profile, Proofs: verifier, PodStep: uint16(guard.PodStep),
		Coordinator: workloadobservation.GuardCoordinatorConfig{
			Key: fence, ClusterID: scope.ClusterID, ComponentID: scope.ComponentID, ControllerID: scope.ControllerID,
			Endpoint: endpoint, Slots: slots, Journal: journal, Graph: trust.Graph,
			RenderTarget: s.ProfileClaim != nil, RequireProjectionAcceptance: guard.PodStep != 0,
			Selectors: func(target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([]string, error) {
				digests := make([]string, len(owners))
				for index, owner := range owners {
					digest, err := scopedGuardSelector(uint16(index+1), owner, fence, target, read)
					if err != nil {
						return nil, err
					}
					digests[index] = digest
				}
				return digests, nil
			},
		},
	}, nil
}

func scopedGuardSelector(step uint16, owner workloadobservation.ReceiptOwner, fence workloadfence.Key,
	target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope,
) (string, error) {
	if owner.Role != workloadobservation.ReceiptEffectRole {
		return workloadobservation.GuardSelectorDigest(step, owner, target, read)
	}
	selection, err := scopedeffect.SelectionFor(fence, target)
	if err != nil {
		return "", err
	}
	return selection.Digest()
}

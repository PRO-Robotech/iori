// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func (c scopedObservationOpeningConfig) loadProjectionMetadata(installation string, scope workloadobservation.ObservationOpeningScopePin) (
	workloadobservation.ObservationOpeningTrust, ed25519.PublicKey, error,
) {
	var empty workloadobservation.ObservationOpeningTrust
	authority, err := ownerFingerprint(c.AuthoritySHA256)
	if err != nil || authority == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(c.IssuerURI) || !jwsv1.ValidID(c.KeyID) {
		return empty, nil, errors.New("invalid Projection metadata issuer or journal pin")
	}
	public, err := decodeProofKey(c.PublicKey)
	if err != nil {
		return empty, nil, err
	}
	effect, plan, projection := workloadobservation.ReceiptEffectRole, workloadobservation.ReceiptPlanRole, workloadobservation.ReceiptProjectionRole
	roles := [...]workloadobservation.ReceiptRole{effect, plan, effect, projection, effect, plan, effect}
	if len(c.Steps) != len(roles) {
		return empty, nil, errors.New("Projection metadata requires all seven signed steps")
	}
	pins := make(map[workloadobservation.ReceiptRole]scopedObservationStepConfig, 3)
	owners := make(map[workloadobservation.ReceiptRole]*workloadobservation.OwnerReceiptVerifier, 3)
	for i, role := range roles {
		step := c.Steps[i]
		var predecessors []int
		if i > 0 {
			predecessors = []int{i}
		}
		if workloadobservation.ReceiptRole(step.Role) != role || !slices.Equal(step.Predecessors, predecessors) ||
			step.PublicKey == c.PublicKey || step.OwnerURI == c.IssuerURI {
			return empty, nil, errors.New("invalid Projection metadata receipt step or predecessor")
		}
		if prior, found := pins[role]; found {
			if prior.OwnerURI != step.OwnerURI || prior.KeyID != step.KeyID || prior.PublicKey != step.PublicKey {
				return empty, nil, errors.New("Projection metadata role changes identity between steps")
			}
			continue
		}
		key, err := decodeProofKey(step.PublicKey)
		if err != nil {
			return empty, nil, err
		}
		owner := workloadobservation.ReceiptOwner{Role: role, Identity: step.OwnerURI}
		verifier, err := workloadobservation.NewProjectionMetadataOwnerReceiptVerifier(owner, step.KeyID, key)
		if err != nil {
			return empty, nil, err
		}
		pins[role], owners[role] = step, verifier
	}
	graph, err := workloadobservation.NewProjectionMetadataObservationGraph(installation, c.CoordinatorURI,
		owners[effect], owners[plan], owners[projection])
	if err != nil {
		return empty, nil, err
	}
	return workloadobservation.ObservationOpeningTrust{
		Graph: graph, Issuer: c.IssuerURI, KeyID: c.KeyID, Authority: authority, Scope: scope,
	}, public, nil
}

type projectionMetadataAPISlot struct {
	ID                string                            `json:"id"`
	Target            scopedObservationTarget           `json:"target"`
	Opening           scopedObservationOpeningConfig    `json:"opening"`
	Projection        scopedObservationProjectionConfig `json:"projection"`
	Effect            scopedObservationProjectionConfig `json:"effect"`
	Plan              scopedObservationMetadataConfig   `json:"plan"`
	EffectOwnerID     string                            `json:"effectOwnerId"`
	ProfileID         string                            `json:"profileId"`
	ProfileDigest     string                            `json:"profileDigest"`
	NamespaceUID      string                            `json:"namespaceUid"`
	ServiceAccountUID string                            `json:"serviceAccountUid"`
	ServiceAccountID  string                            `json:"serviceAccountId"`
	ClientID          string                            `json:"clientId"`
	KVMount           string                            `json:"kvMount"`
	VaultAudience     string                            `json:"vaultAudience"`
}

func (s projectionMetadataAPISlot) load(ctx context.Context, loaded apiruntime.Config, first scopedObservationOpeningConfig,
	signingKey ed25519.PrivateKey, journal workloadobservation.ProjectionMetadataJournal, slots uint8,
) (apiserver.ProjectionMetadataSlot, error) {
	var empty apiserver.ProjectionMetadataSlot
	pin := s.Target.pin()
	trust, public, err := s.Opening.loadProjectionMetadata(loaded.Vault.InstallationID, pin)
	if err != nil {
		return empty, err
	}
	if trust.Authority != journal.Authority() || !public.Equal(signingKey.Public()) || trust.Issuer != first.IssuerURI || trust.KeyID != first.KeyID {
		return empty, errors.New("Projection metadata requires the installed journal and opening issuer")
	}
	signer, err := workloadobservation.NewProjectionMetadataOpeningSigner(trust, signingKey)
	if err != nil {
		return empty, err
	}
	openings, err := workloadobservation.NewProjectionMetadataOpeningVerifier(trust, public)
	if err != nil {
		return empty, err
	}
	for _, participant := range []scopedObservationProjectionConfig{s.Projection, s.Effect} {
		if err := checkScopedObservationProfile(ctx, loaded, participant.Profile, s.Target); err != nil {
			return empty, err
		}
	}
	peers := []string{s.Projection.Profile.PeerURI, s.Effect.Profile.PeerURI, s.Plan.PeerURI}
	fingerprints := []string{s.Projection.PeerKeySHA256, s.Effect.PeerKeySHA256, s.Plan.PeerKeySHA256}
	var peerKeys [3][sha256.Size]byte
	for i, peer := range peers {
		key, err := ownerFingerprint(fingerprints[i])
		if err != nil || key == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(peer) ||
			slices.Contains(peers[:i], peer) || slices.Contains(peerKeys[:i], key) || peer == trust.Issuer {
			return empty, errors.New("Projection metadata requires separate TLS identities and exact key pins")
		}
		for _, step := range s.Opening.Steps {
			if peer == step.OwnerURI {
				return empty, errors.New("Projection metadata TLS peers must differ from receipt owners")
			}
		}
		peerKeys[i] = key
	}
	if s.Plan.OwnerURI != s.Opening.Steps[1].OwnerURI || !jwsv1.ValidID(s.EffectOwnerID) || loaded.PrivateKaname.Audience == s.VaultAudience ||
		s.Projection.Profile.ClientID == s.Effect.Profile.ClientID || s.ClientID == s.Effect.Profile.ClientID {
		return empty, errors.New("Projection metadata requires exact owner and distinct OAuth profiles")
	}
	endpoint := loaded.Vault.Transport.Endpoint
	endpoint.KVMount = s.KVMount
	parts := apigrpc.ProjectionMetadataParticipants{
		Plan:          apigrpc.ScopedMetadataSlot{PeerURI: s.Plan.PeerURI, OwnerURI: s.Plan.OwnerURI, PeerKeySHA256: peerKeys[2]},
		EffectProfile: s.Effect.Profile,
		EffectPeerKey: peerKeys[1],
		Journal:       journal,
	}
	key := workloadfence.Key{InstallationID: loaded.Vault.InstallationID, OwnerID: s.EffectOwnerID, Address: pin.Address, TargetID: pin.WorkloadTargetID}
	plan := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: s.Plan.OwnerURI}
	return apiserver.ProjectionMetadataSlot{
		Lifecycle: apigrpc.ProjectionMetadataLifecycleSlot{
			ID: s.ID, InstallationID: loaded.Vault.InstallationID, Profile: s.Projection.Profile, PeerKeySHA256: peerKeys[0],
			Target: pin, ProfileID: s.ProfileID, ProfileDigest: s.ProfileDigest, NamespaceUID: s.NamespaceUID, ServiceAccountUID: s.ServiceAccountUID,
			Vault: endpoint, VaultAudience: s.VaultAudience, ServiceAccountID: s.ServiceAccountID, ClientID: s.ClientID,
			Signer: signer, Openings: openings, Participants: &parts,
		},
		Graph: trust.Graph, Slots: slots,
		Selectors: func(target workloadobservation.ObservationTarget, request workloadobservation.ProjectionMetadataRequest) ([]string, error) {
			return projectionMetadataSelectors(target, request, key, plan)
		},
	}, nil
}

func projectionMetadataSelectors(target workloadobservation.ObservationTarget, request workloadobservation.ProjectionMetadataRequest,
	key workloadfence.Key, plan workloadobservation.ReceiptOwner,
) ([]string, error) {
	selectors := make([]string, 7)
	for i := range selectors {
		step := uint16(i + 1)
		var err error
		switch step {
		case 2, 6:
			selectors[i], err = scopedplan.ProjectionMetadataPlanSelector(step, plan, target, request)
		case workloadobservation.ProjectionMetadataTransitionStep:
			selectors[i], err = workloadobservation.ProjectionMetadataACLSelector(target, request.Digest)
		default:
			selectors[i], err = scopedeffect.ProjectionMetadataSelectorDigest(key, target, step)
		}
		if err != nil {
			return nil, err
		}
	}
	return selectors, nil
}

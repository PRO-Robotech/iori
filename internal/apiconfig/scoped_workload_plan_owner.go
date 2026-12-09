// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedWorkloadPlanConfig struct {
	GuardPeerURI   string                         `json:"guardPeerUri"`
	Slot           string                         `json:"slot"`
	Target         scopedObservationTarget        `json:"target"`
	EffectOwnerID  string                         `json:"effectOwnerId"`
	Effect         ReadOwner                      `json:"effect"`
	Coordinator    ReadOwner                      `json:"coordinator"`
	Opening        scopedObservationOpeningConfig `json:"opening"`
	Layout         scopedPlanLayout               `json:"layout"`
	Receipt        scopedPlanReceiptConfig        `json:"receipt"`
	Proof          scopedGuardProofConfig         `json:"proof"`
	VaultOrigin    string                         `json:"vaultOrigin"`
	VaultNamespace string                         `json:"vaultNamespace,omitempty"`
	KVMount        string                         `json:"kvMount"`
	VaultAudience  string                         `json:"vaultAudience"`
	KanameIssuer   string                         `json:"kanameIssuer"`
}

type scopedPlanLayout struct {
	Before   int `json:"before"`
	Material int `json:"material"`
	After    int `json:"after"`
}

func (layout scopedPlanLayout) signed() (workloadobservation.PlanOpeningLayout, bool) {
	if layout.Before <= 0 || layout.Before >= layout.Material || layout.Material >= layout.After ||
		layout.After > walauthority.MaxObservationSteps {
		return workloadobservation.PlanOpeningLayout{}, false
	}
	return workloadobservation.PlanOpeningLayout{
		Before: uint16(layout.Before), Material: uint16(layout.Material), After: uint16(layout.After),
	}, true
}

type scopedPlanReceiptConfig struct {
	OwnerURI string `json:"ownerUri"`
	KeyID    string `json:"keyId"`
	SeedFile string `json:"seedFile"`
}

func (cfg workloadPlanOwnerConfiguration) openScopedPlanOwner(reader, publisher *http.Server,
	plans effectreadback.ApprovedWorkloadPlanStore, material effectreadback.WorkloadProfileVerifier, budget time.Duration,
) (http.Handler, error) {
	profile := cfg.ScopedObservation
	scope := profile.Target.pin()
	if !jwsv1.ValidID(profile.Slot) || !jwsv1.ValidID(profile.EffectOwnerID) ||
		!ownerhttp.ValidPeerURI(profile.GuardPeerURI) || profile.GuardPeerURI == profile.Opening.CoordinatorURI ||
		!cfg.allowsScopedPlanCaller(profile.GuardPeerURI, profile.Target) {
		return nil, errors.New("scoped Plan requires an installed reader for its exact target")
	}
	trust, openingKey, err := profile.Opening.load(cfg.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey)
	if err != nil {
		return nil, err
	}
	layout, validLayout := profile.Layout.signed()
	owners, ok := openings.PlanOpeningOwners(layout)
	if !validLayout || !ok || owners[1].Identity != profile.Receipt.OwnerURI ||
		profile.Opening.Steps[layout.Material-1].KeyID != profile.Receipt.KeyID {
		return nil, errors.New("scoped Plan requires its exact Effect, Material and Effect graph")
	}

	proofs, err := profile.loadProof(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	effectTLS, coordinatorTLS, err := cfg.loadScopedPlanTransports(reader, publisher, budget)
	if err != nil {
		return nil, err
	}
	signer, err := profile.loadPlanReceipt()
	if err != nil {
		return nil, err
	}
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: profile.EffectOwnerID, TargetID: scope.WorkloadTargetID,
		Address: scope.Address}
	effect, err := scopedeffect.NewClient(scopedeffect.ClientConfig{Transport: effectTLS, Key: key, OwnerURI: owners[0].Identity, Openings: openings})
	if err != nil {
		return nil, err
	}
	claims, err := apigrpc.NewObservationPlanClient(coordinatorTLS, profile.Slot)
	if err != nil {
		return nil, err
	}
	return scopedplan.NewHandler(scopedplan.HandlerConfig{
		Key: key, Layout: layout, OwnerURI: profile.Receipt.OwnerURI, CallerURI: profile.GuardPeerURI,
		Proofs: proofs, Openings: openings, Effect: effect, Claims: claims, Plans: plans, Material: material,
		Signer: signer, Timeout: budget,
	})
}

func (cfg workloadPlanOwnerConfiguration) allowsScopedPlanCaller(caller string, target scopedObservationTarget) bool {
	for _, peer := range cfg.Readers {
		if peer.PeerURI != caller {
			continue
		}
		for _, scope := range peer.Scopes {
			if scope.AccountID == target.AccountID && scope.ProjectID == target.ProjectID &&
				slices.Contains(scope.TargetIDs, target.WorkloadTargetID) {
				return true
			}
		}
	}
	return false
}

func (cfg scopedWorkloadPlanConfig) loadProof(installation string) (*workloadgrant.Verifier, error) {
	if !exactHTTPSOrigin(cfg.VaultOrigin) {
		return nil, errors.New("scoped Plan requires the exact Vault origin from the workload proof profile")
	}
	key, err := decodeProofKey(cfg.Proof.Key.PublicKey)
	if err != nil {
		return nil, err
	}
	return workloadgrant.NewVerifier(workloadgrant.Config{
		InstallationID: installation, ClusterID: cfg.Target.ClusterID, ProfileID: cfg.Proof.ProfileID,
		ProfileDigest: cfg.Proof.ProfileDigest, Audience: cfg.Proof.Audience, OAuthIssuer: cfg.KanameIssuer,
		VaultAudience: cfg.VaultAudience, Endpoint: vaultkv.Endpoint{
			Origin: cfg.VaultOrigin, Namespace: cfg.VaultNamespace, KVMount: cfg.KVMount, AuthMode: vaultkv.AuthProtectedOAuth,
		},
	}, vaultgrant.RoleKey{Issuer: cfg.Proof.Key.Issuer, KeyID: cfg.Proof.Key.KeyID, Key: key})
}

func (cfg workloadPlanOwnerConfiguration) loadScopedPlanTransports(reader, publisher *http.Server, budget time.Duration) (effect, coordinator ownerhttp.Config, err error) {
	profile := cfg.ScopedObservation
	peers := []string{profile.Effect.PeerURI, profile.Coordinator.PeerURI, cfg.WAL.Owner.PeerURI, profile.Opening.CoordinatorURI, profile.GuardPeerURI}
	identities := []vaultRouteIdentity{
		{&reader.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&publisher.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
	}
	walTLS, err := cfg.WAL.Owner.TLS.Load()
	if err != nil {
		return effect, coordinator, err
	}
	identities = append(identities, vaultRouteIdentity{&walTLS.Certificates[0], x509.ExtKeyUsageClientAuth})
	for _, upstream := range []struct {
		owner ReadOwner
		dst   *ownerhttp.Config
	}{{profile.Effect, &effect}, {profile.Coordinator, &coordinator}} {
		origin, err := ioriclient.NormalizeOrigin(upstream.owner.Origin)
		if err != nil || origin != upstream.owner.Origin {
			return effect, coordinator, errors.New("scoped Plan requires exact owner HTTPS origins")
		}
		*upstream.dst, err = loadWorkloadOwnerTransport(upstream.owner, budget, peers...)
		if err != nil {
			return effect, coordinator, err
		}
		upstream.dst.MinTLSVersion = tls.VersionTLS13
		identities = append(identities, vaultRouteIdentity{&upstream.dst.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return effect, coordinator, err
	}
	for _, role := range identities {
		if key, ok := role.certificate.Leaf.PublicKey.(ed25519.PublicKey); ok {
			encoded := base64.RawURLEncoding.EncodeToString(key)
			if encoded == profile.Proof.Key.PublicKey || encoded == profile.Opening.PublicKey ||
				slices.ContainsFunc(profile.Opening.Steps, func(step scopedObservationStepConfig) bool { return step.PublicKey == encoded }) {
				return effect, coordinator, errors.New("scoped Plan TLS keys must be distinct from observation and delivery signing keys")
			}
		}
	}
	return effect, coordinator, nil
}

func (cfg scopedWorkloadPlanConfig) loadPlanReceipt() (*workloadobservation.OwnerReceiptSigner, error) {
	seed, err := readMaterial(cfg.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("scoped Plan requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if public != cfg.Opening.Steps[cfg.Layout.Material-1].PublicKey || public == cfg.Proof.Key.PublicKey {
		return nil, errors.New("scoped Plan receipt key must match its installed step and be separate from delivery signing")
	}
	return workloadobservation.NewOwnerReceiptSigner(workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptPlanRole, Identity: cfg.Receipt.OwnerURI,
	}, cfg.Receipt.KeyID, key)
}

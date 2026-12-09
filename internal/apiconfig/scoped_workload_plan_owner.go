// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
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
	GuardPeerURI            string                         `json:"guardPeerUri"`
	GuardPeerKeySHA256      string                         `json:"guardPeerKeySha256,omitempty"`
	ProjectionPeerURI       string                         `json:"projectionPeerUri,omitempty"`
	ProjectionPeerKeySHA256 string                         `json:"projectionPeerKeySha256,omitempty"`
	Slot                    string                         `json:"slot"`
	Target                  scopedObservationTarget        `json:"target"`
	EffectOwnerID           string                         `json:"effectOwnerId"`
	Effect                  ReadOwner                      `json:"effect"`
	Coordinator             ReadOwner                      `json:"coordinator"`
	Opening                 scopedObservationOpeningConfig `json:"opening"`
	Layout                  scopedPlanLayout               `json:"layout,omitempty"`
	Receipt                 scopedPlanReceiptConfig        `json:"receipt"`
	Proof                   scopedGuardProofConfig         `json:"proof"`
	VaultOrigin             string                         `json:"vaultOrigin"`
	VaultNamespace          string                         `json:"vaultNamespace,omitempty"`
	KVMount                 string                         `json:"kvMount"`
	VaultAudience           string                         `json:"vaultAudience"`
	KanameIssuer            string                         `json:"kanameIssuer"`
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
	var peers []scopedOwnerPeer
	if profile.ProjectionPeerURI != "" || profile.ProjectionPeerKeySHA256 != "" {
		var err error
		peers, err = scopedOwnerReaderPeers(profile.GuardPeerURI, profile.GuardPeerKeySHA256,
			profile.ProjectionPeerURI, profile.ProjectionPeerKeySHA256)
		if err != nil || !cfg.allowsScopedPlanCaller(profile.ProjectionPeerURI, profile.Target) {
			return nil, errors.New("scoped Plan requires a separate pinned Projection reader for its exact target")
		}
	} else if profile.GuardPeerKeySHA256 != "" {
		return nil, errors.New("scoped Plan Guard key pin requires the multi-phase Projection enrollment")
	}
	trust, openingKey, err := profile.Opening.load(cfg.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey)
	if err != nil {
		return nil, err
	}
	layout, phases, validLayout := profile.installedLayouts(openings, len(peers) != 0)
	owners, ok := openings.PlanOpeningOwners(layout)
	if !validLayout || !ok || owners[1].Identity != profile.Receipt.OwnerURI ||
		profile.Opening.Steps[layout.Material-1].KeyID != profile.Receipt.KeyID {
		return nil, errors.New("scoped Plan requires its exact Effect, Material and Effect graph")
	}

	proofs, err := profile.loadProof(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	if len(peers) != 0 {
		proofKey, err := decodeProofKey(profile.Proof.Key.PublicKey)
		if err != nil || openings.UsesSigningKey(proofKey) {
			return nil, errors.New("scoped Plan requires a separate delivery proof signing key")
		}
	}
	effectTLS, coordinatorTLS, err := cfg.loadScopedPlanTransports(reader, publisher, budget, peers)
	if err != nil {
		return nil, err
	}
	signer, err := profile.loadPlanReceipt(layout.Material)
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
	handler := scopedplan.HandlerConfig{
		Key: key, OwnerURI: profile.Receipt.OwnerURI,
		Proofs: proofs, Openings: openings, Effect: effect, Claims: claims, Plans: plans, Material: material,
		Signer: signer, Timeout: budget,
	}
	if len(phases) == 0 {
		handler.Layout, handler.CallerURI = layout, profile.GuardPeerURI
		return scopedplan.NewHandler(handler)
	}
	variants := []scopedplan.HandlerVariant{{Layout: layout, CallerURI: peers[0].uri, CallerKeySHA256: peers[0].key}}
	for _, phase := range phases {
		variants = append(variants, scopedplan.HandlerVariant{Layout: phase.Plan, CallerURI: peers[1].uri, CallerKeySHA256: peers[1].key})
	}
	scoped, err := scopedplan.NewMultiHandler(handler, variants)
	if err != nil {
		return nil, err
	}
	// The reader listener also serves ordinary Plan requests. Enforce the pins
	// for these two enrolled callers there while retaining its other readers.
	verify := reader.TLSConfig.VerifyConnection
	reader.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if verify != nil {
			if err := verify(state); err != nil {
				return err
			}
		}
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
			return errors.New("scoped Plan requires a verified reader certificate")
		}
		known, exact := scopedOwnerReaderPeer(peers, state.PeerCertificates[0])
		if known && !exact {
			return errors.New("unrecognized scoped Plan reader key or identity")
		}
		return nil
	}
	return scoped, nil
}

func (cfg scopedWorkloadPlanConfig) installedLayouts(openings *workloadobservation.ObservationOpeningVerifier, multi bool) (
	workloadobservation.PlanOpeningLayout, []workloadobservation.DeploymentProjectionPhaseLayout, bool,
) {
	if !multi {
		layout, valid := cfg.Layout.signed()
		return layout, nil, valid
	}
	layout, ok := openings.DeploymentOpeningLayout()
	if !ok {
		return workloadobservation.PlanOpeningLayout{}, nil, false
	}
	if cfg.Layout != (scopedPlanLayout{}) {
		pinned, ok := cfg.Layout.signed()
		if !ok || pinned != layout.Plan {
			return workloadobservation.PlanOpeningLayout{}, nil, false
		}
	}
	return layout.Plan, scopedDeploymentProjectionPhases(layout), true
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

func (cfg workloadPlanOwnerConfiguration) loadScopedPlanTransports(reader, publisher *http.Server, budget time.Duration,
	readers []scopedOwnerPeer,
) (effect, coordinator ownerhttp.Config, err error) {
	profile := cfg.ScopedObservation
	peers := []string{profile.Effect.PeerURI, profile.Coordinator.PeerURI, cfg.WAL.Owner.PeerURI, profile.Opening.CoordinatorURI, profile.GuardPeerURI}
	if len(readers) != 0 {
		peers = append(peers, profile.ProjectionPeerURI, profile.Opening.IssuerURI)
		peers, err = scopedOwnerReceiptURIs(peers, profile.Opening.Steps)
		if err != nil {
			return effect, coordinator, err
		}
	}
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
		if scopedOwnerPeerKey(readers, sha256.Sum256(role.certificate.Leaf.RawSubjectPublicKeyInfo)) {
			return effect, coordinator, errors.New("scoped Plan reader keys must be distinct from local TLS keys")
		}
		if key, ok := role.certificate.Leaf.PublicKey.(ed25519.PublicKey); ok {
			encoded := base64.RawURLEncoding.EncodeToString(key)
			if encoded == profile.Proof.Key.PublicKey || encoded == profile.Opening.PublicKey ||
				slices.ContainsFunc(profile.Opening.Steps, func(step scopedObservationStepConfig) bool { return step.PublicKey == encoded }) {
				return effect, coordinator, errors.New("scoped Plan TLS keys must be distinct from observation and delivery signing keys")
			}
		}
	}
	if len(readers) != 0 {
		if err := separateScopedOwnerSigningPins(readers, profile.Opening, profile.Proof.Key.PublicKey); err != nil {
			return effect, coordinator, err
		}
	}
	return effect, coordinator, nil
}

func (cfg scopedWorkloadPlanConfig) loadPlanReceipt(material uint16) (*workloadobservation.OwnerReceiptSigner, error) {
	seed, err := readMaterial(cfg.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("scoped Plan requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if public != cfg.Opening.Steps[material-1].PublicKey || public == cfg.Proof.Key.PublicKey {
		return nil, errors.New("scoped Plan receipt key must match its installed step and be separate from delivery signing")
	}
	return workloadobservation.NewOwnerReceiptSigner(workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptPlanRole, Identity: cfg.Receipt.OwnerURI,
	}, cfg.Receipt.KeyID, key)
}

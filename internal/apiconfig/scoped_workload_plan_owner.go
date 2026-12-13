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
	GuardPeerURI            string                                      `json:"guardPeerUri"`
	GuardPeerKeySHA256      string                                      `json:"guardPeerKeySha256,omitempty"`
	ProjectionPeerURI       string                                      `json:"projectionPeerUri,omitempty"`
	ProjectionPeerKeySHA256 string                                      `json:"projectionPeerKeySha256,omitempty"`
	Slot                    string                                      `json:"slot"`
	Target                  scopedObservationTarget                     `json:"target"`
	EffectOwnerID           string                                      `json:"effectOwnerId"`
	Effect                  ReadOwner                                   `json:"effect"`
	Coordinator             ReadOwner                                   `json:"coordinator"`
	Opening                 scopedObservationOpeningConfig              `json:"opening"`
	Layout                  scopedPlanLayout                            `json:"layout,omitempty"`
	Receipt                 scopedPlanReceiptConfig                     `json:"receipt"`
	Proof                   scopedGuardProofConfig                      `json:"proof"`
	VaultOrigin             string                                      `json:"vaultOrigin"`
	VaultNamespace          string                                      `json:"vaultNamespace,omitempty"`
	KVMount                 string                                      `json:"kvMount"`
	VaultAudience           string                                      `json:"vaultAudience"`
	KanameIssuer            string                                      `json:"kanameIssuer"`
	ProjectionMetadata      *scopedWorkloadPlanProjectionMetadataConfig `json:"projectionMetadata,omitempty"`
}

type scopedWorkloadPlanProjectionMetadataConfig struct {
	Slot                   string                         `json:"slot"`
	PeerURI                string                         `json:"peerUri"`
	PeerKeySHA256          string                         `json:"peerKeySha256"`
	LifecyclePeerURI       string                         `json:"lifecyclePeerUri"`
	LifecyclePeerKeySHA256 string                         `json:"lifecyclePeerKeySha256"`
	PrivateClientID        string                         `json:"privateClientId"`
	ServiceAccountID       string                         `json:"serviceAccountId"`
	ClientID               string                         `json:"clientId"`
	Effect                 ReadOwner                      `json:"effect"`
	Coordinator            ReadOwner                      `json:"coordinator"`
	Opening                scopedObservationOpeningConfig `json:"opening"`
	Receipt                scopedPlanReceiptConfig        `json:"receipt"`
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
	} else if profile.ProjectionMetadata != nil {
		var err error
		peers, err = scopedOwnerReaderPeers(profile.GuardPeerURI, profile.GuardPeerKeySHA256, "", "")
		if err != nil {
			return nil, err
		}
	} else if profile.GuardPeerKeySHA256 != "" {
		return nil, errors.New("scoped Plan Guard key pin requires a Projection enrollment")
	}
	trust, openingKey, err := profile.Opening.load(cfg.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey)
	if err != nil {
		return nil, err
	}
	layout, phases, validLayout := profile.installedLayouts(openings, len(peers) > 1)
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
	readers := peers
	var metadataRoute scopedplan.ProjectionMetadataRoute
	if metadata := profile.ProjectionMetadata; metadata != nil {
		projectionPeers, err := scopedOwnerReaderPeers(metadata.PeerURI, metadata.PeerKeySHA256,
			metadata.LifecyclePeerURI, metadata.LifecyclePeerKeySHA256)
		if err != nil || len(projectionPeers) != 2 ||
			!cfg.validProjectionMetadataPlanEnrollment(projectionPeers, peers) {
			return nil, errors.New("projection metadata Plan requires dedicated Projection reader and lifecycle credentials")
		}
		metadataRoute = profile.metadataRoute(projectionPeers)
		readers = append(slices.Clone(peers), projectionPeers...)
	}
	transports, err := cfg.loadScopedPlanTransports(reader, publisher, budget, readers)
	if err != nil {
		return nil, err
	}
	signer, err := profile.loadPlanReceipt(layout.Material)
	if err != nil {
		return nil, err
	}
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: profile.EffectOwnerID, TargetID: scope.WorkloadTargetID,
		Address: scope.Address}
	effect, err := scopedeffect.NewClient(scopedeffect.ClientConfig{Transport: transports.effect, Key: key, OwnerURI: owners[0].Identity, Openings: openings})
	if err != nil {
		return nil, err
	}
	claims, err := apigrpc.NewObservationPlanClient(transports.coordinator, profile.Slot)
	if err != nil {
		return nil, err
	}
	handler := scopedplan.HandlerConfig{
		Key: key, OwnerURI: profile.Receipt.OwnerURI,
		Proofs: proofs, Openings: openings, Effect: effect, Claims: claims, Plans: plans, Material: material,
		Signer: signer, Timeout: budget,
	}
	var scoped http.Handler
	if len(peers) == 0 {
		handler.Layout, handler.CallerURI = layout, profile.GuardPeerURI
		scoped, err = scopedplan.NewHandler(handler)
	} else {
		variants := []scopedplan.HandlerVariant{{Layout: layout, CallerURI: peers[0].uri, CallerKeySHA256: peers[0].key}}
		for _, phase := range phases {
			variants = append(variants, scopedplan.HandlerVariant{Layout: phase.Plan, CallerURI: peers[1].uri, CallerKeySHA256: peers[1].key})
		}
		scoped, err = scopedplan.NewMultiHandler(handler, variants)
	}
	if err != nil {
		return nil, err
	}
	if metadata := profile.ProjectionMetadata; metadata != nil {
		metadataHandler, err := cfg.openProjectionMetadataPlan(key, metadataRoute, transports, plans, material, budget)
		if err != nil {
			return nil, err
		}
		guardHandler := scoped
		scoped = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == scopedplan.ProjectionMetadataPath {
				metadataHandler.ServeHTTP(w, r)
				return
			}
			guardHandler.ServeHTTP(w, r)
		})
	}
	if len(readers) != 0 {
		pinScopedPlanReaders(reader, readers)
	}
	return scoped, nil
}

func pinScopedPlanReaders(reader *http.Server, readers []scopedOwnerPeer) {
	// The listener also serves ordinary Plan requests. Exact credentials for
	// installed scoped readers are enforced before any path is dispatched.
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
		known, exact := scopedOwnerReaderPeer(readers, state.PeerCertificates[0])
		if known && !exact {
			return errors.New("unrecognized scoped Plan reader key or identity")
		}
		return nil
	}
}

func (cfg workloadPlanOwnerConfiguration) validProjectionMetadataPlanEnrollment(metadataPeers, legacyPeers []scopedOwnerPeer) bool {
	profile := cfg.ScopedObservation
	metadata := profile.ProjectionMetadata
	if metadata.Slot == profile.Slot {
		return false
	}
	native, found := cfg.DirectMaterials[profile.Target.WorkloadTargetID]
	canonical, err := ioriclient.NormalizeOrigin(native.VaultOrigin)
	if !found || err != nil || canonical != profile.VaultOrigin || native.VaultNamespace != profile.VaultNamespace ||
		native.IoriKVMount != profile.KVMount || native.ClusterID != profile.Target.ClusterID || native.ProtectedOwnerOrigin == "" ||
		native.Subjects[profile.Target.AccountID+"/"+profile.Target.ApplicationID] != "service_account:"+metadata.ServiceAccountID {
		return false
	}
	for _, peer := range metadataPeers {
		if peer.uri == profile.GuardPeerURI || peer.uri == profile.ProjectionPeerURI || scopedOwnerPeerKey(legacyPeers, peer.key) ||
			slices.ContainsFunc(cfg.Readers, func(p effectreadback.WorkloadPlanPeer) bool { return p.PeerURI == peer.uri }) ||
			slices.ContainsFunc(cfg.Provisioners, func(p effectreadback.WorkloadPlanPeer) bool { return p.PeerURI == peer.uri }) {
			return false
		}
	}
	return true
}

func (cfg scopedWorkloadPlanConfig) metadataRoute(peers []scopedOwnerPeer) scopedplan.ProjectionMetadataRoute {
	metadata := cfg.ProjectionMetadata
	return scopedplan.ProjectionMetadataRoute{
		Slot: metadata.Slot, CallerURI: peers[0].uri, CallerKeySHA256: peers[0].key,
		Identity: workloadobservation.ProjectionMetadataIdentity{
			PeerURI: peers[1].uri, PeerKeySHA256: peers[1].key, SubjectID: "service_account:" + cfg.Target.ControllerID,
			ClientID: metadata.PrivateClientID, AccountID: cfg.Target.AccountID,
		},
		Vault:         vaultkv.Endpoint{Origin: cfg.VaultOrigin, Namespace: cfg.VaultNamespace, KVMount: cfg.KVMount, AuthMode: vaultkv.AuthProtectedOAuth},
		VaultAudience: cfg.VaultAudience, ServiceAccountID: metadata.ServiceAccountID, ClientID: metadata.ClientID,
	}
}

func (cfg workloadPlanOwnerConfiguration) openProjectionMetadataPlan(key workloadfence.Key, route scopedplan.ProjectionMetadataRoute,
	transports scopedPlanOwnerTransports, plans effectreadback.ApprovedWorkloadPlanStore, material effectreadback.WorkloadProfileVerifier, budget time.Duration,
) (http.Handler, error) {
	profile := cfg.ScopedObservation
	metadata := profile.ProjectionMetadata
	trust, public, err := metadata.Opening.loadProjectionMetadata(cfg.InstallationID, profile.Target.pin())
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewProjectionMetadataOpeningVerifier(trust, public)
	if err != nil {
		return nil, err
	}
	effectOwner, ok := openings.ProjectionMetadataStepOwner(1)
	if !ok || metadata.Opening.Steps[1].KeyID != metadata.Receipt.KeyID || metadata.Opening.Steps[5].KeyID != metadata.Receipt.KeyID {
		return nil, errors.New("projection metadata Plan requires the installed Effect and Plan receipt identities")
	}
	effect, err := scopedeffect.NewProjectionMetadataClient(scopedeffect.ClientConfig{
		Transport: transports.metadataEffect, Key: key, OwnerURI: effectOwner.Identity, Openings: openings,
	})
	if err != nil {
		return nil, err
	}
	claims, err := apigrpc.NewProjectionMetadataPlanClaimClient(transports.metadataCoordinator, metadata.Slot)
	if err != nil {
		return nil, err
	}
	receiptKey, err := metadata.Receipt.loadKey(metadata.Opening.Steps[1].PublicKey, profile.Proof.Key.PublicKey)
	if err != nil {
		return nil, err
	}
	defer clear(receiptKey)
	signer, err := workloadobservation.NewProjectionMetadataOwnerReceiptSigner(workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptPlanRole, Identity: metadata.Receipt.OwnerURI,
	}, metadata.Receipt.KeyID, receiptKey)
	if err != nil {
		return nil, err
	}
	return scopedplan.NewProjectionMetadataHandler(scopedplan.ProjectionMetadataHandlerConfig{
		Key: key, OwnerURI: metadata.Receipt.OwnerURI, Route: route, Openings: openings, Effect: effect, Claims: claims,
		Plans: plans, Material: material, Signer: signer, Timeout: budget,
	})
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

type scopedPlanOwnerTransports struct {
	effect, coordinator                 ownerhttp.Config
	metadataEffect, metadataCoordinator ownerhttp.Config
}

func (cfg workloadPlanOwnerConfiguration) loadScopedPlanTransports(reader, publisher *http.Server, budget time.Duration,
	readers []scopedOwnerPeer,
) (scopedPlanOwnerTransports, error) {
	profile := cfg.ScopedObservation
	var transports scopedPlanOwnerTransports
	type upstreamOwner struct {
		owner ReadOwner
		dst   *ownerhttp.Config
	}
	upstreams := []upstreamOwner{{profile.Effect, &transports.effect}, {profile.Coordinator, &transports.coordinator}}
	peers := []string{profile.Effect.PeerURI, profile.Coordinator.PeerURI, cfg.WAL.Owner.PeerURI, profile.Opening.CoordinatorURI, profile.GuardPeerURI}
	guardKeys := scopedPlanSigningKeys(profile.Opening)
	guardKeys = append(guardKeys, profile.Proof.Key.PublicKey)
	signingKeys := slices.Clone(guardKeys)
	if profile.ProjectionPeerURI != "" {
		peers = append(peers, profile.ProjectionPeerURI)
	}
	if len(readers) != 0 {
		peers = append(peers, profile.Opening.IssuerURI)
		var err error
		peers, err = scopedOwnerReceiptURIs(peers, profile.Opening.Steps)
		if err != nil {
			return transports, err
		}
	}
	if metadata := profile.ProjectionMetadata; metadata != nil {
		upstreams = append(upstreams, upstreamOwner{metadata.Effect, &transports.metadataEffect},
			upstreamOwner{metadata.Coordinator, &transports.metadataCoordinator})
		peers = append(peers, metadata.PeerURI, metadata.LifecyclePeerURI)
		if metadata.Effect.PeerURI != profile.Effect.PeerURI {
			peers = append(peers, metadata.Effect.PeerURI)
		}
		if metadata.Coordinator.PeerURI != profile.Coordinator.PeerURI {
			peers = append(peers, metadata.Coordinator.PeerURI)
		}
		if metadata.Opening.IssuerURI == profile.Opening.IssuerURI {
			if metadata.Opening.PublicKey != profile.Opening.PublicKey || metadata.Opening.KeyID != profile.Opening.KeyID {
				return transports, errors.New("shared scoped Plan issuer identity requires the same key")
			}
		} else {
			if slices.Contains(guardKeys, metadata.Opening.PublicKey) {
				return transports, errors.New("projection metadata Plan issuer key conflicts with an installed signing role")
			}
			peers = append(peers, metadata.Opening.IssuerURI)
			signingKeys = append(signingKeys, metadata.Opening.PublicKey)
		}
		for _, step := range metadata.Opening.Steps {
			if slices.Contains(guardKeys, step.PublicKey) || step.PublicKey == metadata.Opening.PublicKey {
				return transports, errors.New("projection metadata Plan requires dedicated observation receipt keys")
			}
			signingKeys = append(signingKeys, step.PublicKey)
		}
		var err error
		peers, err = scopedOwnerReceiptURIs(peers, metadata.Opening.Steps)
		if err != nil {
			return transports, err
		}
	}
	proposals, err := cfg.loadProfileProposalReaders()
	if err != nil {
		return transports, err
	}
	if len(proposals) != 0 {
		proposal := proposals[0]
		if slices.Contains(peers, proposal.PeerURI) || scopedOwnerPeerKey(readers, proposal.PeerKeySHA256) {
			return transports, errors.New("workload profile proposal requires a distinct scoped Plan reader identity")
		}
		peers = append(peers, proposal.PeerURI)
		readers = append(slices.Clone(readers), scopedOwnerPeer{uri: proposal.PeerURI, key: proposal.PeerKeySHA256})
	}

	identities := []vaultRouteIdentity{
		{&reader.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&publisher.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
	}
	walTLS, err := cfg.WAL.Owner.TLS.Load()
	if err != nil {
		return transports, err
	}
	identities = append(identities, vaultRouteIdentity{&walTLS.Certificates[0], x509.ExtKeyUsageClientAuth})
	for _, upstream := range upstreams {
		origin, err := ioriclient.NormalizeOrigin(upstream.owner.Origin)
		if err != nil || origin != upstream.owner.Origin {
			return transports, errors.New("scoped Plan requires exact owner HTTPS origins")
		}
		*upstream.dst, err = loadWorkloadOwnerTransport(upstream.owner, budget, peers...)
		if err != nil {
			return transports, err
		}
		upstream.dst.MinTLSVersion = tls.VersionTLS13
		identities = append(identities, vaultRouteIdentity{&upstream.dst.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return transports, err
	}
	for _, role := range identities {
		if scopedOwnerPeerKey(readers, sha256.Sum256(role.certificate.Leaf.RawSubjectPublicKeyInfo)) {
			return transports, errors.New("scoped Plan reader keys must be distinct from local TLS keys")
		}
		if key, ok := role.certificate.Leaf.PublicKey.(ed25519.PublicKey); ok &&
			slices.Contains(signingKeys, base64.RawURLEncoding.EncodeToString(key)) {
			return transports, errors.New("scoped Plan TLS keys must be distinct from observation and delivery signing keys")
		}
	}
	if len(readers) != 0 {
		for _, encoded := range signingKeys {
			pin, ok := scopedObservationSigningSPKI(encoded)
			if !ok || scopedOwnerPeerKey(readers, pin) {
				return transports, errors.New("scoped Plan requires separate reader TLS and observation signing keys")
			}
		}
	}
	return transports, nil
}

func scopedPlanSigningKeys(opening scopedObservationOpeningConfig) []string {
	keys := []string{opening.PublicKey}
	for _, step := range opening.Steps {
		keys = append(keys, step.PublicKey)
	}
	return keys
}

func (cfg scopedWorkloadPlanConfig) loadPlanReceipt(material uint16) (*workloadobservation.OwnerReceiptSigner, error) {
	key, err := cfg.Receipt.loadKey(cfg.Opening.Steps[material-1].PublicKey, cfg.Proof.Key.PublicKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return workloadobservation.NewOwnerReceiptSigner(workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptPlanRole, Identity: cfg.Receipt.OwnerURI,
	}, cfg.Receipt.KeyID, key)
}

func (cfg scopedPlanReceiptConfig) loadKey(want, delivery string) (ed25519.PrivateKey, error) {
	seed, err := readMaterial(cfg.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("scoped Plan requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if public != want || public == delivery {
		clear(key)
		return nil, errors.New("scoped Plan receipt key must match its installed step and be separate from delivery signing")
	}
	return key, nil
}

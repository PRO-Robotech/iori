// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedWorkloadProfileOwnerConfiguration struct {
	Version                 int                            `json:"version"`
	InstallationID          string                         `json:"installationId"`
	Timeout                 Duration                       `json:"timeout"`
	Reader                  ControllerListener             `json:"reader"`
	GuardPeerURI            string                         `json:"guardPeerUri"`
	GuardPeerKeySHA256      string                         `json:"guardPeerKeySha256"`
	ProjectionPeerURI       string                         `json:"projectionPeerUri,omitempty"`
	ProjectionPeerKeySHA256 string                         `json:"projectionPeerKeySha256,omitempty"`
	Slot                    string                         `json:"slot"`
	Target                  scopedObservationTarget        `json:"target"`
	EffectOwnerID           string                         `json:"effectOwnerId"`
	Coordinator             ReadOwner                      `json:"coordinator"`
	ClaimPeerKeySHA256      string                         `json:"claimPeerKeySha256"`
	Opening                 scopedObservationOpeningConfig `json:"opening"`
	Layout                  scopedProfileOwnerLayout       `json:"layout,omitempty"`
	Receipt                 scopedPlanReceiptConfig        `json:"receipt"`
	MaterialAuthority       *ReadOwner                     `json:"materialAuthority"`
	Proof                   scopedGuardProofConfig         `json:"proof"`
	VaultOrigin             string                         `json:"vaultOrigin"`
	VaultNamespace          string                         `json:"vaultNamespace,omitempty"`
	KVMount                 string                         `json:"kvMount"`
	VaultAudience           string                         `json:"vaultAudience"`
	KanameIssuer            string                         `json:"kanameIssuer"`
}

type scopedProfileOwnerLayout struct {
	After   int `json:"after"`
	Profile int `json:"profile"`
}

func (layout scopedProfileOwnerLayout) signed() (workloadobservation.ProfileOpeningLayout, bool) {
	if layout.After < 1 || layout.After >= layout.Profile || layout.Profile > walauthority.MaxObservationSteps {
		return workloadobservation.ProfileOpeningLayout{}, false
	}
	return workloadobservation.ProfileOpeningLayout{After: uint16(layout.After), Profile: uint16(layout.Profile)}, true
}

// OpenWorkloadProfileOwner configures signed scoped profile readback.
// Proof profile settings are public verification inputs for the signed read.
func OpenWorkloadProfileOwner(path string) (*http.Server, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted workload profile owner configuration")
	}
	defer clear(raw)
	var cfg scopedWorkloadProfileOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload profile owner configuration"); err != nil {
		return nil, err
	}
	return cfg.open()
}

func (cfg scopedWorkloadProfileOwnerConfiguration) open() (*http.Server, error) {
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > vaultkv.MaxOperationTime ||
		!jwsv1.ValidID(cfg.Slot) || !jwsv1.ValidID(cfg.EffectOwnerID) ||
		!exactHTTPSOrigin(cfg.VaultOrigin) || cfg.MaterialAuthority == nil || !exactHTTPSOrigin(cfg.MaterialAuthority.Origin) {
		return nil, errors.New("invalid version, role, layout or endpoint in workload profile owner configuration")
	}
	peers, err := scopedOwnerReaderPeers(cfg.GuardPeerURI, cfg.GuardPeerKeySHA256, cfg.ProjectionPeerURI, cfg.ProjectionPeerKeySHA256)
	if err != nil {
		return nil, err
	}
	privatePaths := []string{cfg.Reader.KeyFile, cfg.Coordinator.TLS.KeyFile, cfg.Receipt.SeedFile, cfg.MaterialAuthority.TLS.KeyFile}
	for i, path := range privatePaths {
		if slices.Contains(privatePaths[:i], path) {
			return nil, errors.New("workload profile owner requires separate TLS keys and a receipt seed")
		}
	}
	scope := cfg.Target.pin()
	trust, public, err := cfg.Opening.load(cfg.InstallationID, scope)
	if err != nil {
		return nil, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, public)
	if err != nil {
		return nil, err
	}
	layout, phases, validLayout := cfg.installedLayouts(openings, len(peers) > 1)
	owners, ok := openings.ProfileOpeningOwners(layout)
	if !validLayout || !ok || owners[1].Identity != cfg.Receipt.OwnerURI {
		return nil, errors.New("workload profile owner requires its installed closing Effect and Profile bracket")
	}
	signer, err := cfg.loadReceiptSigner(owners[1])
	if err != nil {
		return nil, err
	}
	if !openings.MatchesReceiptSigner(layout.Profile, signer) {
		return nil, errors.New("workload profile owner receipt key does not match its installed Profile step")
	}
	proofKey, err := decodeProofKey(cfg.Proof.Key.PublicKey)
	if err != nil || openings.UsesSigningKey(proofKey) {
		return nil, errors.New("workload profile owner requires a separate delivery proof signing key")
	}
	proofs, err := workloadgrant.NewVerifier(workloadgrant.Config{
		InstallationID: cfg.InstallationID, ClusterID: cfg.Target.ClusterID, ProfileID: cfg.Proof.ProfileID,
		ProfileDigest: cfg.Proof.ProfileDigest, Audience: cfg.Proof.Audience, OAuthIssuer: cfg.KanameIssuer,
		VaultAudience: cfg.VaultAudience, Endpoint: vaultkv.Endpoint{
			Origin: cfg.VaultOrigin, Namespace: cfg.VaultNamespace, KVMount: cfg.KVMount, AuthMode: vaultkv.AuthProtectedOAuth,
		},
	}, vaultgrant.RoleKey{Issuer: cfg.Proof.Key.Issuer, KeyID: cfg.Proof.Key.KeyID, Key: proofKey})
	if err != nil {
		return nil, err
	}
	reader, err := ownerListener(cfg.Reader, "workload profile reader", budget)
	if err != nil {
		return nil, err
	}
	coordinator, err := cfg.loadTLS(reader.TLSConfig, budget, peers)
	if err != nil {
		return nil, err
	}
	claims, err := apigrpc.NewObservationProfileClient(coordinator, cfg.Slot)
	if err != nil {
		return nil, err
	}
	identity, err := openDeliveryIdentityVerification(*cfg.MaterialAuthority, budget, cfg.InstallationID, scope.ClusterID, scope.WorkloadTargetID, deliveryScopedProfileCaller)
	if err != nil {
		return nil, err
	}
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.EffectOwnerID,
		TargetID: scope.WorkloadTargetID, Address: scope.Address}
	config := scopedprofile.HandlerConfig{
		Key: key, OwnerURI: owners[1].Identity, Proofs: proofs, Openings: openings,
		Identity: identity, Claims: claims, Signer: signer, Timeout: budget,
	}
	var handler http.Handler
	if len(phases) == 0 {
		config.Layout, config.CallerURI = layout, cfg.GuardPeerURI
		handler, err = scopedprofile.NewHandler(config)
	} else {
		variants := []scopedprofile.HandlerVariant{{Layout: layout, CallerURI: peers[0].uri, CallerKeySHA256: peers[0].key}}
		for _, phase := range phases {
			variants = append(variants, scopedprofile.HandlerVariant{
				Layout:    workloadobservation.ProfileOpeningLayout{After: phase.Plan.After, Profile: phase.Profile},
				CallerURI: peers[1].uri, CallerKeySHA256: peers[1].key,
			})
		}
		handler, err = scopedprofile.NewMultiHandler(config, variants)
	}
	if err != nil {
		return nil, err
	}
	reader.Handler = handler
	return reader, nil
}

func (cfg scopedWorkloadProfileOwnerConfiguration) installedLayouts(openings *workloadobservation.ObservationOpeningVerifier, multi bool) (
	workloadobservation.ProfileOpeningLayout, []workloadobservation.DeploymentProjectionPhaseLayout, bool,
) {
	if !multi {
		layout, valid := cfg.Layout.signed()
		return layout, nil, valid
	}
	layout, ok := openings.DeploymentOpeningLayout()
	if !ok {
		return workloadobservation.ProfileOpeningLayout{}, nil, false
	}
	initial := workloadobservation.ProfileOpeningLayout{After: layout.Plan.After, Profile: layout.Profile}
	if cfg.Layout != (scopedProfileOwnerLayout{}) {
		pinned, ok := cfg.Layout.signed()
		if !ok || pinned != initial {
			return workloadobservation.ProfileOpeningLayout{}, nil, false
		}
	}
	return initial, scopedDeploymentProjectionPhases(layout), true
}

func scopedDeploymentProjectionPhases(layout workloadobservation.DeploymentOpeningLayout) []workloadobservation.DeploymentProjectionPhaseLayout {
	return []workloadobservation.DeploymentProjectionPhaseLayout{
		layout.BeforeProjection.Before, layout.BeforeProjection.After, layout.AfterProjection.Before, layout.AfterProjection.After,
	}
}

func (cfg scopedWorkloadProfileOwnerConfiguration) loadReceiptSigner(owner workloadobservation.ReceiptOwner) (*workloadobservation.OwnerReceiptSigner, error) {
	seed, err := readMaterial(cfg.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("workload profile owner requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	return workloadobservation.NewOwnerReceiptSigner(owner, cfg.Receipt.KeyID, key)
}

func (cfg scopedWorkloadProfileOwnerConfiguration) loadTLS(reader *tls.Config, budget time.Duration, readers []scopedOwnerPeer) (ownerhttp.Config, error) {
	claimPin, claimErr := ownerFingerprint(cfg.ClaimPeerKeySHA256)
	if !exactHTTPSOrigin(cfg.Coordinator.Origin) || claimErr != nil ||
		claimPin == ([sha256.Size]byte{}) || scopedOwnerPeerKey(readers, claimPin) {
		return ownerhttp.Config{}, errors.New("workload profile owner requires distinct reader and Claim key pins and an exact coordinator origin")
	}
	tlsPeers := []string{cfg.Coordinator.PeerURI, cfg.Opening.CoordinatorURI, cfg.Opening.IssuerURI}
	for _, peer := range readers {
		tlsPeers = append(tlsPeers, peer.uri)
	}
	peers, err := scopedOwnerReceiptURIs(tlsPeers, cfg.Opening.Steps)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	coordinator, err := loadWorkloadOwnerTransport(cfg.Coordinator, budget, peers...)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	materialTLS, err := cfg.MaterialAuthority.TLS.Load()
	if err != nil {
		return ownerhttp.Config{}, errors.New("cannot load workload profile identity authority TLS")
	}
	material := &materialTLS.Certificates[0]
	if err := separateVaultRouteIdentities(peers, []vaultRouteIdentity{
		{certificate: &reader.Certificates[0], usage: x509.ExtKeyUsageServerAuth},
		{certificate: &coordinator.ClientCertificate, usage: x509.ExtKeyUsageClientAuth},
		{certificate: material, usage: x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return ownerhttp.Config{}, errors.New("workload profile owner requires separate valid TLS identities")
	}
	claimKey := sha256.Sum256(coordinator.ClientCertificate.Leaf.RawSubjectPublicKeyInfo)
	readerKey := sha256.Sum256(reader.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	materialKey := sha256.Sum256(material.Leaf.RawSubjectPublicKeyInfo)
	if claimKey != claimPin || scopedOwnerPeerKey(readers, readerKey) || scopedOwnerPeerKey(readers, materialKey) {
		return ownerhttp.Config{}, errors.New("workload profile owner TLS keys do not match their enrolled roles")
	}
	localAndPeer := append(slices.Clone(readers), scopedOwnerPeer{key: claimKey}, scopedOwnerPeer{key: readerKey}, scopedOwnerPeer{key: materialKey})
	if err := separateScopedOwnerSigningPins(localAndPeer, cfg.Opening, cfg.Proof.Key.PublicKey); err != nil {
		return ownerhttp.Config{}, err
	}
	reader.MinVersion = tls.VersionTLS13
	reader.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && len(state.PeerCertificates) != 0 && state.PeerCertificates[0] != nil {
			if _, exact := scopedOwnerReaderPeer(readers, state.PeerCertificates[0]); exact {
				return nil
			}
		}
		return errors.New("unrecognized workload profile reader peer")
	}
	coordinator.MinTLSVersion = tls.VersionTLS13
	return coordinator, nil
}

type scopedOwnerPeer struct {
	uri string
	key [sha256.Size]byte
}

func scopedOwnerReaderPeers(guardURI, guardFingerprint, projectionURI, projectionFingerprint string) ([]scopedOwnerPeer, error) {
	guardPin, err := ownerFingerprint(guardFingerprint)
	if err != nil || guardPin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(guardURI) {
		return nil, errors.New("scoped owner requires an exact Guard reader URI and key pin")
	}
	peers := []scopedOwnerPeer{{uri: guardURI, key: guardPin}}
	if projectionURI == "" && projectionFingerprint == "" {
		return peers, nil
	}
	projectionPin, err := ownerFingerprint(projectionFingerprint)
	if err != nil || projectionPin == ([sha256.Size]byte{}) || projectionPin == guardPin ||
		projectionURI == guardURI || !ownerhttp.ValidPeerURI(projectionURI) {
		return nil, errors.New("scoped owner requires a distinct Projection reader URI and key pin")
	}
	return append(peers, scopedOwnerPeer{uri: projectionURI, key: projectionPin}), nil
}

func scopedOwnerPeerKey(peers []scopedOwnerPeer, key [sha256.Size]byte) bool {
	return slices.ContainsFunc(peers, func(peer scopedOwnerPeer) bool { return peer.key == key })
}

func scopedOwnerReaderPeer(peers []scopedOwnerPeer, leaf *x509.Certificate) (known, exact bool) {
	key := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, peer := range peers {
		sameURI := ownerhttp.MatchesPeerURI(leaf, peer.uri)
		if sameURI || key == peer.key {
			return true, sameURI && key == peer.key
		}
	}
	return false, false
}

func scopedOwnerReceiptURIs(tlsPeers []string, steps []scopedObservationStepConfig) ([]string, error) {
	peers := slices.Clone(tlsPeers)
	for _, step := range steps {
		if slices.Contains(tlsPeers, step.OwnerURI) {
			return nil, errors.New("scoped owner requires distinct receipt and TLS identities")
		}
		if !slices.Contains(peers, step.OwnerURI) {
			peers = append(peers, step.OwnerURI)
		}
	}
	return peers, nil
}

func separateScopedOwnerSigningPins(peers []scopedOwnerPeer, opening scopedObservationOpeningConfig, proofKey string) error {
	signingKeys := []string{opening.PublicKey, proofKey}
	for _, step := range opening.Steps {
		signingKeys = append(signingKeys, step.PublicKey)
	}
	for _, encoded := range signingKeys {
		public, err := decodeProofKey(encoded)
		if err != nil {
			return err
		}
		spki, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return err
		}
		if scopedOwnerPeerKey(peers, sha256.Sum256(spki)) {
			return errors.New("scoped owner requires separate TLS and observation signing keys")
		}
	}
	return nil
}

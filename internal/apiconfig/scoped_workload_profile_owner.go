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
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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
	Version            int                            `json:"version"`
	InstallationID     string                         `json:"installationId"`
	Timeout            Duration                       `json:"timeout"`
	Reader             ControllerListener             `json:"reader"`
	GuardPeerURI       string                         `json:"guardPeerUri"`
	GuardPeerKeySHA256 string                         `json:"guardPeerKeySha256"`
	Slot               string                         `json:"slot"`
	Target             scopedObservationTarget        `json:"target"`
	EffectOwnerID      string                         `json:"effectOwnerId"`
	Coordinator        ReadOwner                      `json:"coordinator"`
	ClaimPeerKeySHA256 string                         `json:"claimPeerKeySha256"`
	Opening            scopedObservationOpeningConfig `json:"opening"`
	Layout             scopedProfileOwnerLayout       `json:"layout"`
	Receipt            scopedPlanReceiptConfig        `json:"receipt"`
	Kubernetes         workloadKubernetesReader       `json:"kubernetes"`
	Proof              scopedGuardProofConfig         `json:"proof"`
	VaultOrigin        string                         `json:"vaultOrigin"`
	VaultNamespace     string                         `json:"vaultNamespace,omitempty"`
	KVMount            string                         `json:"kvMount"`
	VaultAudience      string                         `json:"vaultAudience"`
	KanameIssuer       string                         `json:"kanameIssuer"`
}

type scopedProfileOwnerLayout struct {
	After   int `json:"after"`
	Profile int `json:"profile"`
}

// OpenWorkloadProfileOwner configures the scoped Kubernetes identity reader.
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
		cfg.Layout.After < 1 || cfg.Layout.After >= cfg.Layout.Profile || cfg.Layout.Profile > walauthority.MaxObservationSteps ||
		!exactHTTPSOrigin(cfg.Kubernetes.Origin) || !exactHTTPSOrigin(cfg.VaultOrigin) ||
		!validMaterialPath(cfg.Kubernetes.ReadTokenFile) || cfg.Kubernetes.ReadTokenFile == "/var/run/secrets/kubernetes.io/serviceaccount/token" {
		return nil, errors.New("invalid version, role, layout or endpoint in workload profile owner configuration")
	}
	privatePaths := []string{cfg.Reader.KeyFile, cfg.Coordinator.TLS.KeyFile, cfg.Receipt.SeedFile, cfg.Kubernetes.ReadTokenFile}
	for i, path := range privatePaths {
		if slices.Contains(privatePaths[:i], path) {
			return nil, errors.New("workload profile owner requires separate key, seed and Kubernetes credential files")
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
	layout := workloadobservation.ProfileOpeningLayout{After: uint16(cfg.Layout.After), Profile: uint16(cfg.Layout.Profile)}
	owners, ok := openings.ProfileOpeningOwners(layout)
	if !ok || owners[1].Identity != cfg.Receipt.OwnerURI {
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
	coordinator, err := cfg.loadTLS(reader.TLSConfig, budget)
	if err != nil {
		return nil, err
	}
	claims, err := apigrpc.NewObservationProfileClient(coordinator, cfg.Slot)
	if err != nil {
		return nil, err
	}
	kubeRoots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, errors.New("cannot load workload profile owner Kubernetes CA")
	}
	identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: scope.ClusterID, Origin: cfg.Kubernetes.Origin, RootCAs: kubeRoots, Timeout: budget,
		Credentials: effectTokenFile(cfg.Kubernetes.ReadTokenFile, true),
	})
	if err != nil {
		return nil, err
	}
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.EffectOwnerID,
		TargetID: scope.WorkloadTargetID, Address: scope.Address}
	handler, err := scopedprofile.NewHandler(scopedprofile.HandlerConfig{
		Key: key, Layout: layout, OwnerURI: owners[1].Identity, CallerURI: cfg.GuardPeerURI, Proofs: proofs, Openings: openings,
		Identity: identity, Claims: claims, Signer: signer, Timeout: budget,
	})
	if err != nil {
		return nil, err
	}
	reader.Handler = handler
	return reader, nil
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

func (cfg scopedWorkloadProfileOwnerConfiguration) loadTLS(reader *tls.Config, budget time.Duration) (ownerhttp.Config, error) {
	guardPin, guardErr := ownerFingerprint(cfg.GuardPeerKeySHA256)
	claimPin, claimErr := ownerFingerprint(cfg.ClaimPeerKeySHA256)
	if !exactHTTPSOrigin(cfg.Coordinator.Origin) || guardErr != nil || claimErr != nil ||
		guardPin == ([sha256.Size]byte{}) || claimPin == ([sha256.Size]byte{}) || guardPin == claimPin {
		return ownerhttp.Config{}, errors.New("workload profile owner requires distinct Guard and Claim key pins and an exact coordinator origin")
	}
	tlsPeers := []string{cfg.GuardPeerURI, cfg.Coordinator.PeerURI, cfg.Opening.CoordinatorURI, cfg.Opening.IssuerURI}
	peers := slices.Clone(tlsPeers)
	for _, step := range cfg.Opening.Steps {
		if slices.Contains(tlsPeers, step.OwnerURI) {
			return ownerhttp.Config{}, errors.New("workload profile owner requires distinct receipt and TLS identities")
		}
		if !slices.Contains(peers, step.OwnerURI) {
			peers = append(peers, step.OwnerURI)
		}
	}
	coordinator, err := loadWorkloadOwnerTransport(cfg.Coordinator, budget, peers...)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	if err := separateVaultRouteIdentities(peers, []vaultRouteIdentity{
		{certificate: &reader.Certificates[0], usage: x509.ExtKeyUsageServerAuth},
		{certificate: &coordinator.ClientCertificate, usage: x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return ownerhttp.Config{}, errors.New("workload profile owner requires separate valid TLS identities")
	}
	claimKey := sha256.Sum256(coordinator.ClientCertificate.Leaf.RawSubjectPublicKeyInfo)
	readerKey := sha256.Sum256(reader.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	if claimKey != claimPin || readerKey == guardPin {
		return ownerhttp.Config{}, errors.New("workload profile owner TLS keys do not match their enrolled roles")
	}
	signingKeys := []string{cfg.Opening.PublicKey, cfg.Proof.Key.PublicKey}
	for _, step := range cfg.Opening.Steps {
		signingKeys = append(signingKeys, step.PublicKey)
	}
	for _, encoded := range signingKeys {
		public, err := decodeProofKey(encoded)
		if err != nil {
			return ownerhttp.Config{}, err
		}
		spki, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return ownerhttp.Config{}, err
		}
		key := sha256.Sum256(spki)
		if key == guardPin || key == claimPin || key == readerKey {
			return ownerhttp.Config{}, errors.New("workload profile owner requires separate TLS and observation signing keys")
		}
	}
	reader.MinVersion = tls.VersionTLS13
	reader.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], cfg.GuardPeerURI) ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != guardPin {
			return errors.New("unrecognized workload profile reader peer")
		}
		return nil
	}
	coordinator.MinTLSVersion = tls.VersionTLS13
	return coordinator, nil
}

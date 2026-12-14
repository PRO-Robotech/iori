// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type projectionMetadataEffectConfig struct {
	Slot              string                         `json:"slot"`
	Opening           scopedObservationOpeningConfig `json:"opening"`
	Receipt           scopedEffectReceiptConfig      `json:"receipt"`
	PlanPeerURI       string                         `json:"planPeerUri"`
	PlanPeerKeySHA256 string                         `json:"planPeerKeySha256"`
	Coordinator       ReadOwner                      `json:"coordinator"`
	BearerFile        string                         `json:"bearerFile"`
}

func (cfg workloadEffectConfiguration) loadProjectionMetadataEffectTransport(budget time.Duration, scopedPeers []string) (
	scopedOwnerPeer, ownerhttp.Config, error,
) {
	profile := cfg.ProjectionMetadata
	if !jwsv1.ValidID(profile.Slot) || !ownerhttp.ValidPeerURI(profile.Receipt.OwnerURI) || !jwsv1.ValidID(profile.Receipt.KeyID) ||
		!validMaterialPath(profile.Receipt.SeedFile) || !validMaterialPath(profile.BearerFile) ||
		!ownerhttp.ValidPeerURI(profile.PlanPeerURI) || !exactHTTPSOrigin(profile.Coordinator.Origin) {
		return scopedOwnerPeer{}, ownerhttp.Config{}, scopedeffect.ErrConfig
	}
	pinned, err := ownerFingerprint(profile.PlanPeerKeySHA256)
	if err != nil || pinned == ([sha256.Size]byte{}) {
		return scopedOwnerPeer{}, ownerhttp.Config{}, errors.New("Projection metadata Effect requires the exact Plan peer SPKI pin")
	}
	if slices.Contains([]string{cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Kubernetes.RetirementReadTokenFile,
		profile.Receipt.SeedFile, profile.Coordinator.TLS.KeyFile}, profile.BearerFile) ||
		profile.Coordinator.TLS.KeyFile == cfg.Controller.Connection.TLS.KeyFile {
		return scopedOwnerPeer{}, ownerhttp.Config{}, errors.New("Projection metadata Effect requires dedicated private client credentials")
	}
	reserved := append(slices.Clone(scopedPeers), cfg.Controller.ControlPeerURI, cfg.Controller.Connection.PeerURI,
		cfg.PlanOwner.PeerURI, cfg.WAL.Owner.PeerURI, profile.Coordinator.PeerURI, profile.Opening.IssuerURI)
	for _, peer := range cfg.Readers {
		reserved = append(reserved, peer.PeerURI)
	}
	for _, peer := range cfg.RetirementReaders {
		reserved = append(reserved, peer.PeerURI)
	}
	if cfg.RetirementRuntimeOwner != nil {
		reserved = append(reserved, cfg.RetirementRuntimeOwner.PeerURI)
	}
	if cfg.Rollout != nil {
		reserved = append(reserved, cfg.Rollout.PermitOwner.PeerURI, cfg.Rollout.SettlementPeerURI)
	}
	for _, step := range profile.Opening.Steps {
		reserved = append(reserved, step.OwnerURI)
	}
	if slices.Contains(reserved, profile.PlanPeerURI) {
		return scopedOwnerPeer{}, ownerhttp.Config{}, errors.New("Projection metadata Effect requires a distinct Plan reader identity")
	}
	private, err := loadWorkloadOwnerTransport(profile.Coordinator, budget, append(reserved, profile.PlanPeerURI)...)
	if err != nil {
		return scopedOwnerPeer{}, ownerhttp.Config{}, err
	}
	return scopedOwnerPeer{uri: profile.PlanPeerURI, key: pinned}, private, nil
}

func (cfg workloadEffectConfiguration) loadProjectionMetadataEffect(key workloadfence.Key, peer scopedOwnerPeer,
	private ownerhttp.Config, certificates []tls.Certificate, guard *WorkloadEffectScopedObservation,
) (WorkloadEffectScopedObservation, error) {
	profile := cfg.ProjectionMetadata
	certificate := private.ClientCertificate.Leaf
	if certificate == nil || len(certificate.URIs) != 1 || certificate.URIs[0] == nil {
		return WorkloadEffectScopedObservation{}, scopedeffect.ErrConfig
	}
	privateURI := certificate.URIs[0].String()
	privatePin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	if privatePin == peer.key {
		return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect Plan and private client keys must differ")
	}
	pins := []scopedOwnerPeer{peer, {key: privatePin}}
	for _, existing := range certificates {
		leaf := existing.Leaf
		if leaf == nil || ownerhttp.MatchesPeerURI(leaf, peer.uri) || ownerhttp.MatchesPeerURI(leaf, privateURI) {
			return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect requires separate TLS identities")
		}
		pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if pin == peer.key || pin == privatePin {
			return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect requires separate TLS keys")
		}
		pins = append(pins, scopedOwnerPeer{key: pin})
	}
	signingKeys := []string{profile.Opening.PublicKey}
	for _, step := range profile.Opening.Steps {
		signingKeys = append(signingKeys, step.PublicKey)
	}
	for _, encoded := range signingKeys {
		pin, ok := scopedObservationSigningSPKI(encoded)
		if !ok || scopedOwnerPeerKey(pins, pin) {
			return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect requires separate TLS and observation signing keys")
		}
	}
	scope := workloadobservation.ObservationOpeningScopePin{
		Address: key.Address, ClusterID: cfg.Slot.ClusterID, ControllerID: cfg.Controller.ID,
		WorkloadTargetID: key.TargetID, ComponentID: cfg.Slot.ComponentID,
	}
	trust, public, err := profile.Opening.loadProjectionMetadata(key.InstallationID, scope)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	openings, err := workloadobservation.NewProjectionMetadataOpeningVerifier(trust, public)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	reservedFiles := []string{profile.Coordinator.TLS.KeyFile, profile.BearerFile}
	if cfg.ScopedObservation != nil {
		reservedFiles = append(reservedFiles, cfg.ScopedObservation.Receipt.SeedFile)
	}
	receiptKey, err := cfg.loadEffectReceiptPrivateKey(profile.Receipt, append(slices.Clone(certificates), private.ClientCertificate), reservedFiles...)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	defer clear(receiptKey)
	if guard != nil && guard.Openings.UsesSigningKey(receiptKey.Public().(ed25519.PublicKey)) {
		return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect requires a separate receipt key")
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: profile.Receipt.OwnerURI}
	signer, err := workloadobservation.NewProjectionMetadataOwnerReceiptSigner(owner, profile.Receipt.KeyID, receiptKey)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	for _, step := range []uint16{1, 3, 5, 7} {
		if !openings.MatchesProjectionMetadataReceiptSigner(step, signer) {
			return WorkloadEffectScopedObservation{}, errors.New("Projection metadata Effect receipt seed does not match the installed graph key")
		}
	}
	credential, err := controllertransport.NewCredentialCandidateReader(cfg.Controller.ID, key.Address.AccountID,
		cfg.Controller.PrivateAudience, effectTokenFile(profile.BearerFile, false))
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	claims, err := apigrpc.NewProjectionMetadataOwnerClient(apigrpc.ObservationOwnerClientConfig{
		Owner: private, Slot: profile.Slot, Credential: credential,
	})
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	return WorkloadEffectScopedObservation{OwnerURI: owner.Identity, Openings: openings, Signer: signer, Client: claims}, nil
}

func (cfg workloadEffectConfiguration) projectionMetadataEffectReader(reader http.Handler, owner *workloadfence.Owner,
	budget time.Duration, peer scopedOwnerPeer, scoped WorkloadEffectScopedObservation,
) (http.Handler, error) {
	key := owner.Key()
	late, err := scopedeffect.NewProjectionMetadataLateObservationAuthority(scoped.Client, key, cfg.Controller.ID)
	if err != nil {
		return nil, err
	}
	physical, err := workloadfence.NewScopedObservationReader(owner, cfg.Controller.ID, late)
	if err != nil {
		return nil, err
	}
	handler, err := scopedeffect.NewProjectionMetadataHandler(scopedeffect.ProjectionMetadataConfig{
		Key: key, OwnerURI: scoped.OwnerURI, CallerURI: peer.uri, CallerSPKI: peer.key, Reader: physical,
		Claims: scoped.Client, Openings: scoped.Openings, Signer: scoped.Signer, Timeout: budget,
	})
	if err != nil {
		return nil, err
	}
	return mountEffectReaderPath(reader, scopedeffect.ProjectionMetadataPath, handler), nil
}

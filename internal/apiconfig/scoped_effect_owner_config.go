// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedEffectOwnerConfiguration struct {
	Slot    string                         `json:"slot"`
	Opening scopedObservationOpeningConfig `json:"opening"`
	Receipt scopedEffectReceiptConfig      `json:"receipt"`
	Callers []scopedEffectCallerConfig     `json:"callers"`
}

type scopedEffectReceiptConfig struct {
	OwnerURI string `json:"ownerUri"`
	KeyID    string `json:"keyId"`
	SeedFile string `json:"seedFile"`
}

type scopedEffectCallerConfig struct {
	PeerURI string `json:"peerUri"`
	Steps   []int  `json:"steps"`
}

func (profile scopedEffectOwnerConfiguration) loadCallers() ([]scopedeffect.Caller, error) {
	if !jwsv1.ValidID(profile.Slot) || !ownerhttp.ValidPeerURI(profile.Receipt.OwnerURI) ||
		!jwsv1.ValidID(profile.Receipt.KeyID) || !validMaterialPath(profile.Receipt.SeedFile) || len(profile.Callers) == 0 {
		return nil, scopedeffect.ErrConfig
	}
	callers := make([]scopedeffect.Caller, 0, len(profile.Callers))
	seen := make(map[string]bool, len(profile.Callers))
	for _, caller := range profile.Callers {
		if !ownerhttp.ValidPeerURI(caller.PeerURI) || seen[caller.PeerURI] || len(caller.Steps) == 0 {
			return nil, scopedeffect.ErrConfig
		}
		seen[caller.PeerURI] = true
		steps := make([]uint16, 0, len(caller.Steps))
		for _, number := range caller.Steps {
			if number <= 0 || number > walauthority.MaxObservationSteps || number > len(profile.Opening.Steps) ||
				slices.Contains(steps, uint16(number)) {
				return nil, scopedeffect.ErrConfig
			}
			step := profile.Opening.Steps[number-1]
			if step.Role != string(workloadobservation.ReceiptEffectRole) || step.OwnerURI != profile.Receipt.OwnerURI ||
				step.KeyID != profile.Receipt.KeyID {
				return nil, errors.New("scoped Effect caller step does not match the installed receipt signer")
			}
			steps = append(steps, uint16(number))
		}
		callers = append(callers, scopedeffect.Caller{PeerURI: caller.PeerURI, Steps: steps})
	}
	return callers, nil
}

func (cfg workloadEffectConfiguration) loadScopedEffectObservation(key workloadfence.Key, private ownerhttp.Config,
	callers []scopedeffect.Caller, reader, control tls.Certificate) (WorkloadEffectScopedObservation, error) {
	profile := cfg.ScopedObservation
	scope := workloadobservation.ObservationOpeningScopePin{
		Address: key.Address, ClusterID: cfg.Slot.ClusterID, ControllerID: cfg.Controller.ID,
		WorkloadTargetID: key.TargetID, ComponentID: cfg.Slot.ComponentID,
	}
	trust, public, err := profile.Opening.load(key.InstallationID, scope)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, public)
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	signer, err := cfg.loadScopedEffectReceiptSigner(callers, []tls.Certificate{reader, control, private.ClientCertificate})
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	credential, err := controllertransport.NewCredentialCandidateReader(cfg.Controller.ID, key.Address.AccountID,
		cfg.Controller.PrivateAudience, effectTokenFile(cfg.Controller.BearerFile, false))
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	claims, err := apigrpc.NewObservationOwnerClient(apigrpc.ObservationOwnerClientConfig{
		Owner: private, Slot: profile.Slot, Credential: credential,
	})
	if err != nil {
		return WorkloadEffectScopedObservation{}, err
	}
	return WorkloadEffectScopedObservation{OwnerURI: profile.Receipt.OwnerURI, Callers: callers, Openings: openings,
		Signer: signer, Client: claims}, nil
}

func (cfg workloadEffectConfiguration) loadScopedEffectReceiptSigner(callers []scopedeffect.Caller,
	certificates []tls.Certificate) (*workloadobservation.OwnerReceiptSigner, error) {
	profile := cfg.ScopedObservation
	receipt := profile.Receipt
	private, err := cfg.loadEffectReceiptPrivateKey(receipt, certificates)
	if err != nil {
		return nil, err
	}
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	for _, caller := range callers {
		for _, number := range caller.Steps {
			step := profile.Opening.Steps[number-1]
			pinned, err := decodeProofKey(step.PublicKey)
			if err != nil || !public.Equal(pinned) {
				return nil, errors.New("scoped Effect receipt seed does not match the installed graph key")
			}
		}
	}
	return workloadobservation.NewOwnerReceiptSigner(workloadobservation.ReceiptOwner{
		Role: workloadobservation.ReceiptEffectRole, Identity: receipt.OwnerURI,
	}, receipt.KeyID, private)
}

func (cfg workloadEffectConfiguration) loadEffectReceiptPrivateKey(receipt scopedEffectReceiptConfig,
	certificates []tls.Certificate, reservedFiles ...string,
) (_ ed25519.PrivateKey, err error) {
	otherSecrets := []string{
		cfg.Signer.SeedFile, cfg.Reader.KeyFile, cfg.Control.KeyFile, cfg.Controller.Connection.TLS.KeyFile,
		cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Kubernetes.RetirementReadTokenFile,
		cfg.PlanOwner.TLS.KeyFile, cfg.Database.DSNFile, cfg.Registry.PasswordFile, cfg.WAL.Owner.TLS.KeyFile,
	}
	if cfg.TransitionSigner != nil {
		otherSecrets = append(otherSecrets, cfg.TransitionSigner.SeedFile)
	}
	if slices.Contains(otherSecrets, receipt.SeedFile) || slices.Contains(reservedFiles, receipt.SeedFile) {
		return nil, errors.New("scoped Effect receipt requires a dedicated Ed25519 seed file")
	}
	seed, err := readMaterial(receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("could not load the protected scoped Effect Ed25519 receipt seed")
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer func() {
		if err != nil {
			clear(private)
		}
	}()
	public := private.Public().(ed25519.PublicKey)
	for _, certificate := range certificates {
		if certificate.Leaf == nil {
			return nil, errors.New("scoped Effect requires the loaded TLS certificate identities")
		}
		if public.Equal(certificate.Leaf.PublicKey) {
			return nil, errors.New("scoped Effect receipt key must be distinct from Effect TLS keys")
		}
	}
	trustSets := []AssignmentProof{cfg.Proofs}
	if cfg.TransitionProofs != nil {
		trustSets = append(trustSets, *cfg.TransitionProofs)
	}
	for _, proofs := range trustSets {
		for _, proof := range proofs.Keys {
			pinned, err := decodeProofKey(proof.PublicKey)
			if err != nil || public.Equal(pinned) {
				return nil, errors.New("scoped Effect receipt key must be distinct from fence proof keys")
			}
		}
	}
	return private, nil
}

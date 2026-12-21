// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedRemotePod struct {
	Authority ReadOwner               `json:"authority"`
	Step      int                     `json:"step"`
	Receipt   scopedPlanReceiptConfig `json:"receipt"`
}

// open binds the Guard to central evidence for an exact Deployment slot.
// The Plan and Profile readbacks arrive separately under the signed opening.
func (pod scopedRemotePod) open(observation protectedWorkloadObservation, key workloadfence.Key, federationAudience string,
	budget time.Duration, proofs *workloadgrant.Verifier, openings *workloadobservation.ObservationOpeningVerifier,
	claims scopedruntime.PodClaimClient, reservedPrivatePaths ...string,
) (*scopedruntime.PodObserver, func(), error) {
	slot := observation.Slot
	address := store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID,
		ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}
	if budget <= 0 || budget > vaultkv.MaxOperationTime || proofs == nil || claims == nil ||
		proofs.Endpoint().AuthMode != vaultkv.AuthProtectedOAuth || proofs.Endpoint().Validate() != nil ||
		key.Address != address || key.TargetID != observation.TargetID || key.OwnerID != observation.WorkloadOwnerID ||
		!observation.Render.ReadOnlyRootFilesystem || observation.Render.RuntimeClassName == "" {
		return nil, nil, errors.New("scoped Guard Pod observation requires an exact protected Deployment slot")
	}
	receipt := pod.Receipt
	privatePaths := append(slices.Clone(reservedPrivatePaths), observation.Controller.BearerFile, observation.Registry.PasswordFile)
	if !validMaterialPath(receipt.SeedFile) || slices.Contains(privatePaths, receipt.SeedFile) ||
		receipt.SeedFile == pod.Authority.TLS.KeyFile || observation.Controller.BearerFile == pod.Authority.TLS.KeyFile ||
		observation.Registry.PasswordFile == pod.Authority.TLS.KeyFile {
		return nil, nil, errors.New("scoped Guard Pod observation requires distinct receipt and private API credentials")
	}
	signer, err := pod.loadReceipt(openings)
	if err != nil {
		return nil, nil, err
	}
	pods, err := openScopedPodEvidence(pod.Authority, budget, key.InstallationID, key.TargetID, slot)
	if err != nil {
		return nil, nil, err
	}
	images, err := observation.Registry.open(budget)
	if err != nil {
		return nil, nil, err
	}
	renderer, err := (nativeWorkloadSamplerConfig{Slot: slot, Render: observation.Render, ManagedRoute: observation.ManagedRoute}).renderer(key, images)
	if err != nil {
		images.Close()
		return nil, nil, err
	}
	observer, err := scopedruntime.NewPodObserver(scopedruntime.PodObserverConfig{
		Key: key, Step: uint16(pod.Step), OwnerURI: receipt.OwnerURI, FederationAudience: federationAudience,
		Renderer: renderer, Pods: pods, Proofs: proofs, Openings: openings, Claims: claims, Signer: signer,
	})
	if err != nil {
		images.Close()
		return nil, nil, err
	}
	return observer, images.Close, nil
}

func (pod scopedRemotePod) loadReceipt(openings *workloadobservation.ObservationOpeningVerifier) (*workloadobservation.OwnerReceiptSigner, error) {
	if pod.Step < 1 || pod.Step > walauthority.MaxObservationSteps {
		return nil, errors.New("scoped Guard Pod observation requires an installed step")
	}
	step := uint16(pod.Step)
	owner, ok := openings.StepOwner(step)
	if !ok || owner.Role != workloadobservation.ReceiptGuardRole || owner.Identity != pod.Receipt.OwnerURI {
		return nil, errors.New("scoped Guard Pod observation receipt owner must match its installed Guard step")
	}
	seed, err := readMaterial(pod.Receipt.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("scoped Guard Pod observation requires a protected 32-byte receipt seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	signer, err := workloadobservation.NewOwnerReceiptSigner(owner, pod.Receipt.KeyID, key)
	if err != nil || !openings.MatchesReceiptSigner(step, signer) {
		return nil, errors.New("scoped Guard Pod observation receipt key must match its installed Guard step")
	}
	return signer, nil
}

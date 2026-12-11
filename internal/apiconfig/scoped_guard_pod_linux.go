// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type scopedRemotePod struct {
	Step    int                     `json:"step"`
	Receipt scopedPlanReceiptConfig `json:"receipt"`
}

// open installs the Guard's local Pod read against the exact Deployment slot.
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
		observation.Job != nil || key.Address != address || key.TargetID != observation.TargetID || key.OwnerID != observation.WorkloadOwnerID ||
		!observation.Render.ReadOnlyRootFilesystem || observation.Render.RuntimeClassName == "" || !exactHTTPSOrigin(observation.Kubernetes.Origin) {
		return nil, nil, errors.New("scoped Guard Pod observation requires an exact protected Deployment slot")
	}
	kubernetes, receipt := observation.Kubernetes, pod.Receipt
	if !validMaterialPath(kubernetes.TokenFile) || kubernetes.TokenFile == "/var/run/secrets/kubernetes.io/serviceaccount/token" ||
		!validMaterialPath(receipt.SeedFile) || receipt.SeedFile == kubernetes.TokenFile {
		return nil, nil, errors.New("scoped Guard Pod observation requires separate receipt and pinned Kubernetes credential files")
	}
	privatePaths := append(slices.Clone(reservedPrivatePaths), observation.Controller.BearerFile, observation.Material.Kubernetes.ReadTokenFile,
		kubernetes.RetirementReadTokenFile, observation.Registry.PasswordFile)
	if slices.Contains(privatePaths, receipt.SeedFile) || slices.Contains(privatePaths, kubernetes.TokenFile) ||
		receipt.SeedFile == observation.Audit.Path || kubernetes.TokenFile == observation.Audit.Path {
		return nil, nil, errors.New("scoped Guard Pod observation requires distinct private material and audit source")
	}
	signer, err := pod.loadReceipt(openings)
	if err != nil {
		return nil, nil, err
	}
	credentials := effectTokenFile(kubernetes.TokenFile, true)
	if token, err := credentials(context.Background()); err != nil || token == "" {
		return nil, nil, errors.New("could not load the dedicated scoped Guard Pod Kubernetes credential")
	}
	roots, err := LoadRoots(kubernetes.CAFile)
	if err != nil {
		return nil, nil, errors.New("could not load the pinned scoped Guard Pod Kubernetes CA")
	}
	audit, err := workloadobservation.NewMetadataAuditFile(observation.Audit.Path, observation.Audit.WebhookName, slot.AccountID, observation.Audit.PodCreator)
	if err != nil {
		return nil, nil, err
	}
	kube := kubeobserve.PodProvenanceConfig{
		Config: kubeobserve.Config{Origin: kubernetes.Origin, RootCAs: roots, Namespace: slot.AccountID,
			MatchLabels: slot.SelectorLabels, Credentials: credentials, Timeout: budget},
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
		Deployment: &kubeobserve.DeploymentProvenancePin{Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
			ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID)},
	}
	pods, err := workloadfederation.NewDeploymentPodObserver(kube, audit, observation.Audit.WebhookName, observation.Audit.PodCreator)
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

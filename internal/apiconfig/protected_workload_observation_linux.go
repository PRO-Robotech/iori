// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// protectedWorkloadObservation holds the read-side dependencies of the Vault
// route's scoped Deployment observation profiles.
type protectedWorkloadObservation struct {
	WorkloadOwnerID  string                        `json:"workloadOwnerId"`
	TargetID         string                        `json:"targetId"`
	ServiceAccountID string                        `json:"serviceAccountId"`
	ClientID         string                        `json:"clientId"`
	Slot             effectSlot                    `json:"slot"`
	Kubernetes       effectKubernetes              `json:"kubernetes"`
	Audit            nativeWorkloadAudit           `json:"audit"`
	Render           effectRendering               `json:"render"`
	Registry         registryOwnerUpstream         `json:"registry"`
	Controller       effectController              `json:"controller"`
	Material         workloadPlanMaterialAuthority `json:"material"`
	ManagedRoute     *nativeWorkloadRoute          `json:"managedRoute,omitempty"`
}

type protectedObservationProfile struct {
	ID, Digest, VaultAudience string
}

func (cfg protectedWorkloadObservation) validate(installation, federationAudience string, endpoint vaultkv.Endpoint, budget time.Duration) error {
	if budget <= 0 || budget > vaultkv.MaxOperationTime || !jwsv1.ValidID(installation) ||
		!jwsv1.ValidID(cfg.WorkloadOwnerID) || !jwsv1.ValidID(cfg.TargetID) || !jwsv1.ValidID(cfg.ServiceAccountID) ||
		!jwsv1.ValidID(cfg.ClientID) || !cfg.Render.ReadOnlyRootFilesystem || cfg.Render.RuntimeClassName == "" ||
		endpoint.AuthMode != vaultkv.AuthProtectedOAuth || endpoint.Validate() != nil || !exactHTTPSOrigin(endpoint.Origin) {
		return errors.New("protected workload observation requires a pinned slot and protected runtime")
	}
	operands := []string{cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Material.Kubernetes.ReadTokenFile}
	for i, operand := range operands {
		if !validMaterialPath(operand) || slices.Contains(operands[:i], operand) {
			return errors.New("protected workload observation requires separate Kubernetes and controller credential files")
		}
	}
	return cfg.validateMaterialPins(federationAudience, endpoint)
}

func (cfg protectedWorkloadObservation) validateMaterialPins(federationAudience string, endpoint vaultkv.Endpoint) error {
	kube, kubeErr := ioriclient.NormalizeOrigin(cfg.Kubernetes.Origin)
	materialKube, materialErr := ioriclient.NormalizeOrigin(cfg.Material.Kubernetes.Origin)
	materialVault, vaultErr := ioriclient.NormalizeOrigin(cfg.Material.VaultOrigin)
	address := cfg.Slot.AccountID + "/" + cfg.Slot.ApplicationID
	if kubeErr != nil || materialErr != nil || kube != materialKube || vaultErr != nil || materialVault != endpoint.Origin ||
		cfg.Material.VaultNamespace != endpoint.Namespace || cfg.Material.ClusterID != cfg.Slot.ClusterID ||
		cfg.Material.Issuer != federationAudience || cfg.Material.KeyID != cfg.ClientID ||
		cfg.Material.Subjects[address] != "service_account:"+cfg.ServiceAccountID || cfg.Material.ProtectedOwnerOrigin == "" {
		return errors.New("protected workload material must match the installed cluster, Vault, and federation subject")
	}
	return nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type workloadPlanMaterialAuthority struct {
	ClusterID              string                   `json:"clusterId"`
	Kubernetes             workloadKubernetesReader `json:"kubernetes"`
	IoriKVMount            string                   `json:"ioriKvMount"`
	KanameOrigin           string                   `json:"kanameOrigin"`
	VaultOrigin            string                   `json:"vaultOrigin"`
	VaultNamespace         string                   `json:"vaultNamespace"`
	Issuer                 string                   `json:"issuer"`
	KeyID                  string                   `json:"keyId"`
	KanameCADigest         string                   `json:"kanameCaDigest"`
	VaultCADigest          string                   `json:"vaultCaDigest"`
	SigningKeyDigest       string                   `json:"signingKeyDigest"`
	ProtectedOwnerOrigin   string                   `json:"protectedOwnerOrigin"`
	ProtectedOwnerCADigest string                   `json:"protectedOwnerCaDigest"`
	Subjects               map[string]string        `json:"subjects"`
}

func (c workloadPlanOwnerConfiguration) loadDirectMaterials(budget time.Duration) (map[string]effectreadback.WorkloadProfileVerifier, error) {
	verify := make(map[string]effectreadback.WorkloadProfileVerifier, len(c.DirectMaterials))
	for target, authority := range c.DirectMaterials {
		if _, known := c.FenceOwners[target]; !known {
			return nil, errors.New("workload material authority requires an installed fence owner")
		}
		reader, err := authority.load(c.InstallationID, budget)
		if err != nil {
			return nil, err
		}
		verify[target] = reader
	}
	return verify, nil
}

func (a workloadPlanMaterialAuthority) load(installation string, budget time.Duration) (effectreadback.WorkloadProfileVerifier, error) {
	kaname, kanameErr := ioriclient.NormalizeOrigin(a.KanameOrigin)
	vault, vaultErr := ioriclient.NormalizeOrigin(a.VaultOrigin)
	mode := vaultkv.AuthKanameJWT
	validTrust := workloaddelivery.ValidMaterialDigest(a.KanameCADigest) && workloaddelivery.ValidMaterialDigest(a.VaultCADigest) &&
		workloaddelivery.ValidMaterialDigest(a.SigningKeyDigest)
	if a.ProtectedOwnerOrigin != "" || a.ProtectedOwnerCADigest != "" {
		mode = vaultkv.AuthProtectedOAuth
		origin, err := ioriclient.NormalizeOrigin(a.ProtectedOwnerOrigin)
		validTrust = err == nil && origin == a.ProtectedOwnerOrigin && origin != kaname && origin != vault &&
			workloaddelivery.ValidMaterialDigest(a.ProtectedOwnerCADigest) &&
			a.KanameCADigest == "" && a.VaultCADigest == "" && a.SigningKeyDigest == ""
	}
	endpoint := vaultkv.Endpoint{Origin: vault, Namespace: a.VaultNamespace, KVMount: a.IoriKVMount, AuthMode: mode}
	if kanameErr != nil || vaultErr != nil || endpoint.Validate() != nil ||
		!workloaddelivery.ValidSubjectTokenAudience(a.Issuer) || !jwsv1.ValidID(a.KeyID) ||
		!validTrust || len(a.Subjects) == 0 {
		return nil, errors.New("invalid workload material authority or delivery trust pins")
	}
	for workload, subject := range a.Subjects {
		account, app, found := strings.Cut(workload, "/")
		if !found || !jwsv1.ValidID(account) || !jwsv1.ValidApplicationID(app) || !workloaddelivery.ValidSubjectID(subject) {
			return nil, errors.New("invalid workload material authority subject pin")
		}
	}
	a.KanameOrigin, a.VaultOrigin = kaname, vault
	reader, err := a.Kubernetes.load(a.ClusterID, budget)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if plan.ClusterID != a.ClusterID {
			return false, nil
		}
		if _, valid := workloadPlanPaths(plan, a.IoriKVMount); !valid {
			return false, nil
		}
		address := plan.Scope.Address
		material, err := reader.ReadDeliveryMaterial(ctx, kubeobserve.ProfileIdentityQuery{
			ClusterID: plan.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
			NamespaceUID: kubeobserve.UID(plan.NamespaceUID), ServiceAccountUID: kubeobserve.UID(plan.ServiceAccountUID),
		}, plan.DirectDelivery.ConfigMap)
		if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return a.matches(installation, plan, material), nil
	}, nil
}

func (a workloadPlanMaterialAuthority) matches(installation string, plan *effectreadback.WorkloadPlan, material kubeobserve.DeliveryMaterial) bool {
	config, err := workloaddelivery.DecodeFileConfig(material.Config)
	if err != nil || !config.ApprovedPaths() || config.Delivery.Validate() != nil ||
		plan.DirectDelivery == nil || !a.materialTrustMatches(*plan.DirectDelivery, config, material) {
		return false
	}

	delivery := config.Delivery
	address := plan.Scope.Address
	expected := workloaddelivery.Scope{
		InstallationID: installation, ClusterID: plan.ClusterID, AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: plan.ComponentID,
		NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID, ProfileID: plan.ProfileID,
		ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest, VaultNamespace: a.VaultNamespace,
		AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10),
	}
	kaname, kanameErr := ioriclient.NormalizeOrigin(delivery.KanameOrigin)
	vault, vaultErr := ioriclient.NormalizeOrigin(delivery.VaultOrigin)
	return delivery.Scope == expected && delivery.SubjectID == a.Subjects[address.AccountID+"/"+address.ApplicationID] &&
		delivery.SubjectTokenAudience == plan.DirectDelivery.SubjectTokenAudience &&
		delivery.VaultAudience == plan.VaultAudience && delivery.Issuer == a.Issuer && delivery.KeyID == a.KeyID &&
		kanameErr == nil && vaultErr == nil && kaname == a.KanameOrigin && vault == a.VaultOrigin &&
		workloadMaterialBindingsMatch(plan, delivery.Bindings)
}

func (a workloadPlanMaterialAuthority) materialTrustMatches(plan effectreadback.DirectDeliveryPlan, config workloaddelivery.FileConfig,
	material kubeobserve.DeliveryMaterial) bool {
	if plan.FederationTokenAudience != "" {
		if config.Protected == nil || a.ProtectedOwnerOrigin == "" || config.Protected.Origin != a.ProtectedOwnerOrigin ||
			config.Protected.FederationTokenAudience != plan.FederationTokenAudience || plan.FederationTokenAudience != a.Issuer ||
			workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA) != plan.MaterialDigest ||
			!workloadMaterialDigestMatches(material.OwnerCA, a.ProtectedOwnerCADigest) {
			return false
		}
		_, err := workloaddelivery.DecodeProtectedOwnerRoots(material.OwnerCA)
		return err == nil
	}
	if config.Protected != nil || a.ProtectedOwnerOrigin != "" || len(material.OwnerCA) != 0 ||
		workloaddelivery.MaterialDigest(material.Config, material.KanameCA, material.VaultCA, material.SigningKey) != plan.MaterialDigest ||
		!workloadMaterialDigestMatches(material.KanameCA, a.KanameCADigest) ||
		!workloadMaterialDigestMatches(material.VaultCA, a.VaultCADigest) ||
		!workloadMaterialDigestMatches(material.SigningKey, a.SigningKeyDigest) {
		return false
	}
	_, err := workloaddelivery.DecodeTrust(material.KanameCA, material.VaultCA, material.SigningKey)
	return err == nil
}

func workloadMaterialDigestMatches(raw []byte, pin string) bool {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) == pin
}

func workloadMaterialBindingsMatch(plan *effectreadback.WorkloadPlan, files []workloaddelivery.Binding) bool {
	if len(files) != len(plan.Render) {
		return false
	}
	kinds := make(map[string]string, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		kinds[binding.Slot] = binding.Kind
	}
	bindings := make(map[workloaddelivery.Binding]struct{}, len(plan.Render))
	for _, render := range plan.Render {
		bindings[workloaddelivery.Binding{
			Reference: workloaddelivery.Reference{Path: render.VaultDataPath, Version: strconv.FormatInt(int64(render.VaultKVVersion), 10)},
			Kind:      kinds[render.Slot], Key: render.Key, FileName: render.FileName,
		}] = struct{}{}
	}
	for _, file := range files {
		if _, found := bindings[file]; !found {
			return false
		}
		delete(bindings, file)
	}
	return len(bindings) == 0
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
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
	Kubernetes             workloadKubernetesReader `json:"kubernetes,omitzero"`
	MaterialAuthority      *ReadOwner               `json:"materialAuthority,omitempty"`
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
		verifier, err := authority.loadCentralVerifier(c.InstallationID, target, deliveryPlanCaller, budget)
		if err != nil {
			return nil, err
		}
		verify[target] = verifier
	}
	return verify, nil
}

func (a workloadPlanMaterialAuthority) validatedPins() (workloadPlanMaterialAuthority, error) {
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
	if !jwsv1.ValidID(a.ClusterID) || kanameErr != nil || vaultErr != nil || endpoint.Validate() != nil ||
		!workloaddelivery.ValidSubjectTokenAudience(a.Issuer) || !jwsv1.ValidID(a.KeyID) ||
		!validTrust || len(a.Subjects) == 0 {
		return workloadPlanMaterialAuthority{}, errors.New("invalid workload material authority or delivery trust pins")
	}
	for workload, subject := range a.Subjects {
		account, app, found := strings.Cut(workload, "/")
		if !found || !jwsv1.ValidID(account) || !jwsv1.ValidApplicationID(app) || !workloaddelivery.ValidSubjectID(subject) {
			return workloadPlanMaterialAuthority{}, errors.New("invalid workload material authority subject pin")
		}
	}
	a.KanameOrigin, a.VaultOrigin = kaname, vault
	return a, nil
}

func (a workloadPlanMaterialAuthority) acceptsPlan(plan *effectreadback.WorkloadPlan) bool {
	if plan == nil || plan.DirectDelivery == nil || plan.ClusterID != a.ClusterID {
		return false
	}
	_, valid := workloadPlanPaths(plan, a.IoriKVMount)
	return valid
}

func (a workloadPlanMaterialAuthority) centralOwner() (ReadOwner, error) {
	if a.Kubernetes != (workloadKubernetesReader{}) || a.MaterialAuthority == nil {
		return ReadOwner{}, errors.New("workload material verification requires the central API and forbids Kubernetes reader configuration")
	}
	return *a.MaterialAuthority, nil
}

func (a workloadPlanMaterialAuthority) loadCentralVerifier(installation, target, caller string, budget time.Duration) (effectreadback.WorkloadProfileVerifier, error) {
	owner, err := a.centralOwner()
	if err != nil {
		return nil, err
	}
	a, err = a.validatedPins()
	if err != nil {
		return nil, err
	}
	verify, err := openDeliveryMaterialVerification(owner, budget, installation, a.ClusterID, target, caller)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if !a.acceptsPlan(plan) || plan.Target.TargetID != target {
			return false, nil
		}
		expected, valid := expectedDeliveryMaterial(installation, a, plan)
		if !valid {
			return false, nil
		}
		return verify(ctx, plan, expected)
	}, nil
}

func (a workloadPlanMaterialAuthority) loadControllerReader(installation string, budget time.Duration) (effectreadback.WorkloadProfileVerifier, error) {
	if a.MaterialAuthority != nil {
		return nil, errors.New("controller workload material reader requires direct Kubernetes access")
	}
	a, err := a.validatedPins()
	if err != nil {
		return nil, err
	}
	reader, err := a.Kubernetes.load(a.ClusterID, budget)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if !a.acceptsPlan(plan) {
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
	expected, ok := expectedDeliveryMaterial(installation, a, plan)
	if !ok {
		return false
	}
	observed, ok := observedDeliveryMaterial(material, plan.DirectDelivery.MaterialDigest)
	return ok && expected == observed
}

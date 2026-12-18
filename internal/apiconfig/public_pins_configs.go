// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "github.com/PRO-Robotech/iori/internal/walauthority"

const (
	installedVaultProjectionIssuer  = "iori-kind-vault-projection-proof-signing"
	installedAPIRouteIssuer         = "iori-kind-api-route-proof"
	installedWorkloadDeliveryIssuer = "iori-kind-workload-delivery"
)

func (c *Config) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	vault := &c.Platform.Vault
	if vault.Protected != nil {
		r.vaultRoleKey(&vault.RoleKey, publicPinVaultProjectionProof, installedVaultProjectionIssuer)
	}
	r.workloadProof(&c.Runtime.AssignmentProof)
	if authority := c.VaultProjectionAuthority; authority != nil && authority.NativeWorkloads != nil &&
		authority.NativeWorkloads.ProfileID == kindDeliveryProfile && authority.NativeWorkloads.TargetID == "initial-workload" &&
		authority.NativeWorkloads.ComponentID == "app" {
		r.deliveryProfile(&authority.NativeWorkloads.ProfileDigest, deliveryProfileInputs{})
	}
	return r
}

func (c *assignmentControllerConfig) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	template := c.AccountTemplate
	if template == nil || template.InstallationWorkload == nil || template.InstallationWorkload.ClusterID != kindDeliveryCluster {
		return r
	}
	r.workloadProof(&c.Proofs)
	for index := range template.Owners {
		owner := &template.Owners[index]
		embedded := owner.EmbeddedWorkload
		if owner.Kind != "workloads" || owner.TargetID != "initial-workload" || owner.WorkloadComponentID != "app" ||
			embedded == nil || embedded.LocalPlan == nil {
			continue
		}
		plan := embedded.LocalPlan
		if plan.ProfileID != kindDeliveryProfile || plan.Material.ClusterID != kindDeliveryCluster ||
			plan.Preparation == nil || plan.Preparation.SubjectTokenAudience != kindDeliveryAudience ||
			embedded.Render.CarrierImage == "" || plan.Material.ProtectedOwnerCADigest == "" {
			continue
		}
		r.deliveryProfile(&plan.Preparation.ProfileDigest, deliveryProfileInputs{
			carrierImage: embedded.Render.CarrierImage, ownerCADigest: plan.Material.ProtectedOwnerCADigest,
		})
	}
	return r
}

func (c *vaultRouteConfiguration) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	if c.Vault.OpenBao != nil {
		r.vaultRoleKey(&c.Proof.Key, publicPinAPIRouteProof, installedAPIRouteIssuer)
		r.vaultRoleKey(&c.Projection.Key, publicPinVaultProjectionProof, installedVaultProjectionIssuer)
	}
	return r
}

func (c *walOwnerConfiguration) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	if c.Profile != walauthority.ProfileKindSingleNode || c.Kubernetes == nil || c.Kubernetes.Namespace != "prt-iori" {
		return r
	}
	roles := [...]struct{ role, serviceAccount, pin string }{
		{"assignmentController", "iori-controller-to-proxy", publicPinControllerCaller},
		{"projectionReconciler", "iori-acl-controller-to-proxy", publicPinReconcilerCaller},
		{"proxy", "iori-proxy-internal", publicPinProxyCaller},
	}
	for _, allowed := range roles {
		caller := c.AllowedCallers[allowed.role]
		uri := "spiffe://iori-kind.local/ns/prt-iori/sa/" + allowed.serviceAccount
		if caller.URI == uri && caller.SPKISHA256 == publicPinMarker+allowed.pin {
			r.pins = append(r.pins, publicPinBinding{allowed.pin, func(value string) {
				caller.SPKISHA256 = value
				c.AllowedCallers[allowed.role] = caller
			}})
		}
	}
	return r
}

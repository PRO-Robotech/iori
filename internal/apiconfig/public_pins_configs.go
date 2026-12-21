// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	installedVaultProjectionIssuer  = "iori-kind-vault-projection-proof-signing"
	installedAPIRouteIssuer         = "iori-kind-api-route-proof"
	installedWorkloadDeliveryIssuer = "iori-kind-workload-delivery"
	installedDatabaseProviderOrigin = "https://iori-controller-native-create.prt-iori.svc.cluster.local:20443"
	installedDatabaseProviderURI    = "spiffe://iori-kind.local/owners/iori-database-provider"
	installedDatabaseMetadataOrigin = "https://iori-vault-workload-route.prt-iori.svc.cluster.local:19443"
	installedDatabaseMetadataURI    = "spiffe://iori-kind.local/owners/iori-proxy"
	installedDatabaseStatusCaller   = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
)

func (c *Config) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	vault := &c.Platform.Vault
	if vault.Protected != nil {
		r.vaultRoleKey(&vault.RoleKey, publicPinVaultProjectionProof, installedVaultProjectionIssuer)
	}
	r.workloadProof(&c.Runtime.AssignmentProof)
	if placement := c.Platform.Placement.InitialWorkload; placement != nil && placement.JobTargetID == "native-jobs" {
		r.nativeJobProof(&c.Runtime.AssignmentProof)
	}
	if authority := c.VaultProjectionAuthority; authority != nil && authority.NativeWorkloads != nil {
		workloads := authority.NativeWorkloads
		if workloads.ProfileID == kindDeliveryProfile && workloads.TargetID == "initial-workload" && workloads.ComponentID == "app" {
			r.deliveryProfile(&workloads.ProfileDigest, deliveryProfileInputs{})
		}
		if directory := c.DatabaseEnrollmentDirectory; directory != nil && kubernetesPodPort(authority.Listen.Address, "11443") &&
			directory.ClientCAFile == "/var/run/iori/api/database-enrollment-client-ca.crt" && directory.ClientCAFile != authority.Listen.ClientCAFile {
			r.pin(&directory.WriterSPKISHA256, publicPinControllerCaller)
		}
	}
	database := c.Platform.References.Databases
	if status := c.Runtime.DatabaseOrderStatus; status != nil && status.Origin == installedDatabaseProviderOrigin &&
		status.PeerURI == installedDatabaseProviderURI && status.CAFile == "/var/run/iori/api/backend-servers-ca.crt" &&
		status.Timeout.Value() == 2*time.Second && !database.EmptyCatalog && database.Owner != nil &&
		database.Owner.Origin == installedDatabaseMetadataOrigin && database.Owner.PeerURI == installedDatabaseMetadataURI {
		r.pin(&status.PeerSPKISHA256, publicPinDatabaseProvider)
	}
	return r
}

func (c *assignmentControllerConfig) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	template := c.AccountTemplate
	if template == nil || template.InstallationWorkload == nil || template.InstallationWorkload.ClusterID != kindDeliveryCluster {
		return r
	}
	if directory := c.DatabaseOrderDirectory; directory != nil && directory.PublicationPeer != nil && directory.StatusPeer != nil &&
		template.InstallationWorkload.DatabaseOrderRegistry != nil && template.InstallationWorkload.NativeAdmission != nil &&
		directory.StatusPeer.PeerURI == installedDatabaseStatusCaller && directory.Listen.Address == ":20443" &&
		directory.Listen.CertificateFile == "/var/run/iori/controller/database-provider.crt" &&
		directory.Listen.KeyFile == "/var/run/iori/controller/database-provider.key" &&
		directory.Listen.ClientCAFile == "/var/run/iori/controller/database-provider-client-ca.crt" {
		r.pin(&directory.StatusPeer.PeerSPKISHA256, publicPinAPICaller)
		if directory.PeerURI == installationProxyInternalURI {
			r.pin(&directory.PeerSPKISHA256, publicPinProxyCaller)
		}
	}
	r.workloadProof(&c.Proofs)
	if job := template.InstallationWorkload.Job; job != nil && job.TargetID == "native-jobs" {
		r.nativeJobProof(&c.Proofs)
	}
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
	if c.Profile != walauthority.ProfileKindSingleNode ||
		c.ControllerObservations == c.LocalController {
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

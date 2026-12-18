// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

func (c *vaultWorkloadRouteConfiguration) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	if c.Vault.OpenBao == nil || c.Proof.ClusterID != kindDeliveryCluster || c.Proof.ProfileID != kindDeliveryProfile {
		return r
	}
	if observation := c.NativeObservation; observation != nil && observation.validPublicDeliveryProfile() {
		r.vaultRoleKey(&c.Proof.Key, publicPinDeliveryProof, installedWorkloadDeliveryIssuer)
		r.pin(&observation.WitnessPublicKey, publicPinWorkloadOwner)
		r.deliveryProfile(&c.Proof.ProfileDigest, deliveryProfileInputs{
			carrierImage: observation.Render.CarrierImage, vaultProfileDigest: c.Vault.ProfileDigest,
		})
	}
	return r
}

func (c *workloadDeliveryOwnerConfiguration) installedPublicReferences() publicPinReferences {
	r := publicPinReferences{installation: c.InstallationID}
	if c.ClusterID != kindDeliveryCluster || c.ProfileID != kindDeliveryProfile {
		return r
	}
	if observation := c.NativeObservation; observation != nil && observation.validPublicDeliveryProfile() {
		r.pin(&observation.WitnessPublicKey, publicPinWorkloadOwner)
		r.deliveryProfile(&c.ProfileDigest, deliveryProfileInputs{carrierImage: observation.Render.CarrierImage})
	}
	return r
}

func (n nativeVaultWorkloadObservation) validPublicDeliveryProfile() bool {
	return n.TargetID == "initial-workload" && n.SubjectTokenAudience == kindDeliveryAudience &&
		n.Render.CarrierImage != "" && n.VaultProfileDigest != ""
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestInstalledPublicPinsResolveGuardAndDeliveryProfiles(t *testing.T) {
	profile, arguments := fixtureDeliveryProfile(t)
	humanVaultDigest := "sha256:" + strings.Repeat("d", 64)
	observation := fmt.Sprintf(`{"vaultProfileDigest":%q,"targetId":"initial-workload","subjectTokenAudience":"urn:iori:workload",
		"render":{"carrierImage":%q},"witnessPublicKey":"@iori-public:workload-owner.ed25519"}`, humanVaultDigest, arguments[5])
	guardSource := fmt.Sprintf(`{"installationId":"iori-mvp","vault":{"openBao":{},"profileDigest":%q},
		"proof":{"clusterId":"iori-kind","profileId":"protected","profileDigest":%q,
		"key":{"issuer":"iori-kind-workload-delivery","keyId":"installation-v1","publicKey":"@iori-public:delivery-proof.ed25519"}},
		"nativeObservation":%s}`, arguments[6], profile, observation)
	var guard vaultWorkloadRouteConfiguration
	readPublicReferenceFixture(t, guardSource, &guard, guard.installedPublicReferences)
	deliverySource := fmt.Sprintf(`{"installationId":"iori-mvp","clusterId":"iori-kind","profileId":"protected",
		"profileDigest":%q,"nativeObservation":%s}`, profile, observation)
	var delivery workloadDeliveryOwnerConfiguration
	readPublicReferenceFixture(t, deliverySource, &delivery, delivery.installedPublicReferences)
	values := publicPinFixture(11)
	if guard.NativeObservation.WitnessPublicKey != values[publicPinWorkloadOwner] ||
		delivery.NativeObservation.WitnessPublicKey != values[publicPinWorkloadOwner] ||
		guard.Proof.Key.PublicKey != values[publicPinDeliveryProof] || delivery.ProfileDigest != guard.Proof.ProfileDigest ||
		!validPublicProfileDigest(guard.Proof.ProfileDigest) || guard.NativeObservation.VaultProfileDigest != humanVaultDigest {
		t.Fatal("authenticated workload delivery configuration does not match guard")
	}
}

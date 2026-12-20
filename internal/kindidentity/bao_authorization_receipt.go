// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const vaultAuthorizationReceiptPath = "/api/v1/namespaces/prt-iori/configmaps/" + vaultReceiptMap

func (api *kubernetesAPI) readVaultEnrollment(ctx context.Context) (publishedConfigMap, error) {
	receipt, err := api.readPublicTrust(ctx, vaultReceiptMap)
	if err != nil {
		return publishedConfigMap{}, err
	}
	if !validVaultEnrollment(receipt) {
		return publishedConfigMap{}, errors.New("Kaname vault enrollment receipt is missing or invalid")
	}
	return receipt, nil
}

func validVaultEnrollmentMetadata(m configMetadata) bool {
	const prefix = "iori.pro-robotech.io/"
	return m.Name == vaultReceiptMap && m.Namespace == "prt-iori" && m.UID != "" &&
		m.Labels[prefix+"installation-id"] == platformInstallationID &&
		m.Annotations["helm.sh/resource-policy"] == "keep" &&
		m.Annotations[prefix+"portal-client-name"] == vaultPortalClient &&
		m.Annotations[prefix+"kaname-issuer"] == platformLoginIssuer &&
		m.Annotations[prefix+"kaname-audience"] == platformLoginOrigin &&
		m.Annotations[prefix+"portal-oauth-callback"] == vaultPortalCallback &&
		m.Annotations[prefix+"portal-enrollment-purpose"] == string(platformsecrets.OAuthVault)
}

func vaultEnrollmentClaim(cm publishedConfigMap) platformsecrets.OAuthEnrollmentClaim {
	return platformsecrets.OAuthEnrollmentClaim{
		Attempt: cm.Data["attempt"],
		Binding: platformsecrets.OAuthEnrollmentBinding(platformInstallationID, "prt-iori", "iori", vaultReceiptMap, cm.Metadata.UID,
			platformsecrets.OAuthVault, vaultPortalClient, platformLoginIssuer, platformLoginOrigin, vaultPortalCallback),
	}
}

func validVaultEnrollment(cm publishedConfigMap) bool {
	claim := vaultEnrollmentClaim(cm)
	return cm.Immutable && validVaultEnrollmentMetadata(cm.Metadata) && len(cm.Data) == 4 && claim.Valid() &&
		cm.Data["binding"] == claim.Binding && kanameauthority.ValidInteractiveClientID(cm.Data["resource-id"]) &&
		kanameauthority.ValidInteractiveOAuthClientID(cm.Data["client-id"])
}

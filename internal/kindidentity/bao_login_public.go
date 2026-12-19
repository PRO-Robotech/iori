// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
)

const platformLoginMap = "openbao-iori-jwt-bootstrap"

// OpenBao is installed before Kaname. Its sealed PKI is the trust source
// available to both the initial JWT mount configuration and every replay.
func (api *kubernetesAPI) publishPlatformLogin(ctx context.Context, pki publishedConfigMap, pkiProfile kindPKIProfile) error {
	if err := validateTrustManagerPKI(pki, pkiProfile); err != nil {
		return err
	}
	ca := pki.Data["kaname-server.ca.crt"]
	data, err := platformLoginDocuments(ca)
	if err != nil {
		return err
	}
	human, profile, workload, workloadProfile := publicLoginDigests(data)
	// Consumers reconstruct the exact JWT config from the Kaname Bundle.
	// Only its digest and the source identity belong in this receipt.
	data["openbao-pki.uid"] = pki.Metadata.UID
	data["openbao-pki.sha256"] = pki.Metadata.Annotations[trustManagerPKIDigest]
	data["kaname-ca.sha256"] = digest([]byte(ca))
	data["jwt-config.sha256"] = digest([]byte(data["jwt-config.json"]))
	delete(data, "kaname-ca.crt")
	delete(data, "jwt-config.json")
	return api.sealPublicTrust(ctx, platformLoginMap, data, map[string]string{
		"iori.pro-robotech.io/jwt-revision-digest":             human,
		"iori.pro-robotech.io/openbao-profile-digest":          profile,
		"iori.pro-robotech.io/workload-jwt-revision-digest":    workload,
		"iori.pro-robotech.io/openbao-workload-profile-digest": workloadProfile,
	})
}

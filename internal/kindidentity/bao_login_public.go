// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

const platformLoginMap = "openbao-iori-jwt-bootstrap"

// OpenBao is installed before Kaname. Its sealed PKI is the trust source
// available to both the initial JWT mount configuration and every replay.
func (api *kubernetesAPI) publishPlatformLogin(ctx context.Context, pki publishedConfigMap) error {
	meta := pki.Metadata
	id, err := uuid.Parse(meta.UID)
	if !pki.Immutable || meta.Name != "openbao-pki" || meta.Namespace != openBaoNamespace ||
		err != nil || id == uuid.Nil || id.String() != meta.UID || meta.ResourceVersion == "" ||
		meta.DeletionTimestamp != nil || len(meta.OwnerReferences) != 0 || len(pki.BinaryData) != 0 ||
		meta.Annotations["meta.helm.sh/release-name"] != "openbao" ||
		meta.Annotations["meta.helm.sh/release-namespace"] != openBaoNamespace ||
		meta.Labels["app.kubernetes.io/managed-by"] != "Helm" || pki.Kind != "ConfigMap" || pki.APIVersion != "v1" {
		return errors.New("missing immutable OpenBao PKI for the JWT profile")
	}
	now := time.Now()
	root, err := kindRoot(pki.Data["root.crt"], now)
	if err != nil {
		return err
	}
	ca := pki.Data["kaname-server.ca.crt"]
	if _, err := kindIntermediate(root, ca, "kaname-server", now); err != nil {
		return err
	}
	data, err := platformLoginDocuments(ca)
	if err != nil {
		return err
	}
	human, profile, workload, workloadProfile := publicLoginDigests(data)
	data["openbao-pki.uid"] = meta.UID
	return api.sealPublicTrust(ctx, platformLoginMap, data, map[string]string{
		"iori.pro-robotech.io/jwt-revision-digest":             human,
		"iori.pro-robotech.io/openbao-profile-digest":          profile,
		"iori.pro-robotech.io/workload-jwt-revision-digest":    workload,
		"iori.pro-robotech.io/openbao-workload-profile-digest": workloadProfile,
	})
}

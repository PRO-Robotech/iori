// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"regexp"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	d5LeaseKeyReceipt = "iori-d5-lease-key"
	d5LeaseKeyPath    = "/api/v1/namespaces/prt-iori/configmaps/" + d5LeaseKeyReceipt
)

const d5ExpectedPublic = "iori.pro-robotech.io/d5-public-key"

var d5LeaseRelease = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (api *kubernetesAPI) reconcileD5LeaseKey(ctx context.Context, reader platformsecrets.Store) error {
	active, err := api.consumerCANamespaceActive(ctx, "prt-iori")
	if err != nil || !active {
		return err
	}
	current, err := api.readD5LeaseKeyReceipt(ctx, "", "")
	if err != nil {
		return err
	}
	release := current.Metadata.Annotations["meta.helm.sh/release-name"]
	installation := current.Metadata.Annotations["iori.pro-robotech.io/installation-id"]
	signer := foundationD5LeaseSigner()
	uid, err := api.helmKeyConsumerUID(ctx, signer, release, "")
	if err != nil {
		return err
	}
	public, err := readD5LeasePublic(ctx, reader)
	if err != nil {
		return err
	}
	if observed, err := api.helmKeyConsumerUID(ctx, signer, release, ""); err != nil || observed != uid {
		return errors.Join(errors.New("the D5 lease signing Deployment changed during public readback"), err)
	}
	return api.publishD5LeaseKey(ctx, current, installation, release, public)
}

func readD5LeasePublic(ctx context.Context, reader platformsecrets.Store) (string, error) {
	for _, key := range []platformsecrets.Key{platformsecrets.IoriD5LeaseSeed, platformsecrets.IoriD5LeasePublic} {
		if err := validPlatformKeyMetadata(ctx, reader.Metadata, key); err != nil {
			return "", errors.New("D5 lease key pair is incomplete in the original OpenBao storage")
		}
	}
	public, err := reader.Read(ctx, platformsecrets.IoriD5LeasePublic)
	if err != nil || public.Version != 1 {
		return "", errors.New("D5 lease public key is unavailable in the original OpenBao storage")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(public.Value))
	if err != nil || len(raw) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(raw) != string(public.Value) {
		return "", errors.New("invalid D5 signing public record")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (api *kubernetesAPI) publishD5LeaseKey(ctx context.Context, current publishedConfigMap, installation, release, public string) error {
	key, err := base64.RawURLEncoding.Strict().DecodeString(public)
	if err != nil || len(key) != ed25519.PublicKeySize || public != base64.RawURLEncoding.EncodeToString(key) ||
		([ed25519.PublicKeySize]byte)(key) == ([ed25519.PublicKeySize]byte{}) {
		return errors.New("invalid D5 signing public key")
	}
	if expectedPin := current.Metadata.Annotations[d5ExpectedPublic]; expectedPin != "" && public != expectedPin {
		return errors.New("D5 lease signing key differs from the enrolled public key")
	}
	data := map[string]string{"phase": "ready", "ed25519": public}
	if current.Immutable {
		if !maps.Equal(current.Data, data) {
			return errors.New("D5 lease signing key differs from its sealed public receipt")
		}
		return nil
	}
	payload, err := json.Marshal(map[string]any{
		"metadata":  map[string]string{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion},
		"immutable": true, "data": data,
	})
	if err != nil {
		return errors.New("could not prepare the public D5 lease key receipt")
	}
	writeErr := api.request(ctx, http.MethodPatch, d5LeaseKeyPath, payload, nil)
	saved, err := api.readD5LeaseKeyReceipt(ctx, installation, release)
	if err != nil || saved.Metadata.UID != current.Metadata.UID || !saved.Immutable || !maps.Equal(saved.Data, data) {
		return errors.Join(errors.New("could not confirm the public D5 lease key receipt"), writeErr, err)
	}
	return nil
}

func (api *kubernetesAPI) readD5LeaseKeyReceipt(ctx context.Context, installation, release string) (publishedConfigMap, error) {
	var receipt publishedConfigMap
	if err := api.get(ctx, d5LeaseKeyPath, &receipt); err != nil {
		return publishedConfigMap{}, err
	}
	meta := receipt.Metadata
	if installation == "" && release == "" {
		installation = meta.Annotations["iori.pro-robotech.io/installation-id"]
		release = meta.Annotations["meta.helm.sh/release-name"]
	}
	if !jwsv1.ValidID(installation) || !d5LeaseRelease.MatchString(release) || receipt.APIVersion != "v1" || receipt.Kind != "ConfigMap" || meta.Name != d5LeaseKeyReceipt || meta.Namespace != "prt-iori" ||
		meta.UID == "" || meta.ResourceVersion == "" || meta.DeletionTimestamp != nil || len(meta.OwnerReferences) != 0 ||
		len(receipt.BinaryData) != 0 || meta.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		meta.Annotations["iori.pro-robotech.io/installation-id"] != installation ||
		meta.Annotations["helm.sh/resource-policy"] != "keep" || meta.Annotations["meta.helm.sh/release-name"] != release ||
		meta.Annotations["meta.helm.sh/release-namespace"] != "prt-iori" ||
		(receipt.Immutable && (len(receipt.Data) != 2 || receipt.Data["phase"] != "ready" || receipt.Data["ed25519"] == "")) ||
		(!receipt.Immutable && len(receipt.Data) != 0) {
		return publishedConfigMap{}, errors.New("invalid D5 lease key installation receipt")
	}
	return receipt, nil
}

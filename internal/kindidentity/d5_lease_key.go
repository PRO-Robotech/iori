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

var d5LeaseRelease = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// InitializeD5LeaseKey runs only as the bounded initializer for the D5 signer.
func InitializeD5LeaseKey(ctx context.Context, installation, release, expectedPin, origin string) error {
	if !jwsv1.ValidID(installation) || !d5LeaseRelease.MatchString(release) {
		return errors.New("invalid D5 lease key installation or release")
	}
	api, err := openPlatformAPIOrigin(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	// Verify the Agent path before any request authorized to create data.
	if err := waitForPlatformAgent(ctx, platformsecrets.IoriD5LeaseSeed, platformsecrets.EnsureWithAgent); err != nil &&
		!errors.Is(err, platformsecrets.ErrNotFound) {
		return err
	}
	return api.initializeD5LeaseKey(ctx, installation, release, expectedPin, platformsecrets.EnsureD5LeaseKeyWithAgent)
}

func (api *kubernetesAPI) initializeD5LeaseKey(ctx context.Context, installation, release, expectedPin string,
	ensure func(context.Context, platformsecrets.Mode) (string, error),
) error {
	current, err := api.readD5LeaseKeyReceipt(ctx, installation, release)
	if err != nil {
		return err
	}
	mode := platformsecrets.ModeBootstrap
	if current.Immutable || expectedPin != "" {
		mode = platformsecrets.ModeVerify
	}
	public, err := ensure(ctx, mode)
	if err != nil {
		return err
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(public)
	if err != nil || len(key) != ed25519.PublicKeySize || public != base64.RawURLEncoding.EncodeToString(key) ||
		([ed25519.PublicKeySize]byte)(key) == ([ed25519.PublicKeySize]byte{}) {
		return errors.New("invalid D5 signing public key")
	}
	if expectedPin != "" && public != expectedPin {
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
	if receipt.APIVersion != "v1" || receipt.Kind != "ConfigMap" || meta.Name != d5LeaseKeyReceipt || meta.Namespace != "prt-iori" ||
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

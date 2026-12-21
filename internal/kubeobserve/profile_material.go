// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const maxDeliveryMaterialBytes = 1 << 20 // Kubernetes ConfigMap data limit.

// DeliveryMaterial holds the exact text bytes projected into the delivery init.
type DeliveryMaterial struct {
	Config     []byte
	KanameCA   []byte
	VaultCA    []byte
	SigningKey []byte
	OwnerCA    []byte
}

// VerifyDeliveryMaterial derives the object name from the complete, framed
// digest of the two protected delivery files. Neither the files nor a caller-
// supplied Kubernetes path cross the controller publication boundary.
func (r *ProfileIdentityReader) VerifyDeliveryMaterial(ctx context.Context, query ProfileIdentityQuery, digest string) (bool, error) {
	name := workloaddelivery.MaterialConfigMapName(digest)
	if name == "" {
		return false, ErrInvalidProfileIdentityQuery
	}
	files, err := r.ReadDeliveryMaterial(ctx, query, name)
	if errors.Is(err, ErrProfileIdentityMismatch) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(files.OwnerCA) != 0 && workloaddelivery.ProtectedMaterialDigest(files.Config, files.OwnerCA) == digest, nil
}

// ReadDeliveryMaterial observes an immutable ConfigMap between live reads of
// the exact active Namespace and ServiceAccount. An HTTP 500 on a ServiceAccount
// GET permits one retry per material read within the same deadline. The reader
// credential needs get access to the named ConfigMap and the profile's identity
// objects.
func (r *ProfileIdentityReader) ReadDeliveryMaterial(ctx context.Context, query ProfileIdentityQuery, configMap string) (DeliveryMaterial, error) {
	if r == nil || r.http == nil {
		return DeliveryMaterial{}, ErrInvalidConfig
	}
	if !r.validIdentityQuery(query) || !workloaddelivery.ValidConfigMapName(configMap) {
		return DeliveryMaterial{}, ErrInvalidProfileIdentityQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return DeliveryMaterial{}, err
	}
	namespacePath := "/api/v1/namespaces/" + query.AccountID
	accountPath := namespacePath + "/serviceaccounts/" + query.ApplicationID
	namespace := profileIdentityResource{
		kind: "Namespace", resource: "namespaces", name: query.AccountID, uid: query.NamespaceUID,
	}
	account := profileIdentityResource{
		kind: "ServiceAccount", resource: "serviceaccounts", name: query.ApplicationID, namespace: query.AccountID, uid: query.ServiceAccountUID,
	}
	retriedAccount := false
	checkAccount := func(ctx context.Context) error {
		status, err := r.checkResource(ctx, credential, accountPath, account)
		if status != http.StatusInternalServerError || retriedAccount {
			return err
		}
		if ctx.Err() != nil {
			return unavailable(ctx)
		}
		retriedAccount = true
		_, err = r.checkResource(ctx, credential, accountPath, account)
		return err
	}
	// Both opening identities are pinned. Keep the Namespace error first and
	// drain the ServiceAccount check before reading material.
	opening, cancelOpening := context.WithCancel(ctx)
	accountResult := make(chan error, 1)
	go func() { accountResult <- checkAccount(opening) }()
	_, namespaceErr := r.checkResource(ctx, credential, namespacePath, namespace)
	if namespaceErr != nil {
		cancelOpening()
	}
	accountErr := <-accountResult
	cancelOpening()
	if namespaceErr != nil {
		return DeliveryMaterial{}, namespaceErr
	}
	if accountErr != nil {
		return DeliveryMaterial{}, accountErr
	}
	material, found, err := r.readConfigMapMaterial(ctx, credential, query.AccountID, configMap)
	if err != nil {
		return DeliveryMaterial{}, err
	}
	if !found {
		return DeliveryMaterial{}, ErrProfileIdentityMismatch
	}
	if err := checkAccount(ctx); err != nil {
		return DeliveryMaterial{}, err
	}
	if _, err := r.checkResource(ctx, credential, namespacePath, namespace); err != nil {
		return DeliveryMaterial{}, err
	}
	return material, nil
}

func (r *ProfileIdentityReader) readConfigMapMaterial(ctx context.Context, credential, namespace, name string) (DeliveryMaterial, bool, error) {
	endpoint := r.origin
	endpoint.Path = "/api/v1/namespaces/" + namespace + "/configmaps/" + name
	raw, status, err := readKubernetesJSONResponse(ctx, r.http, endpoint, credential, maxPageBytes, true)
	if err != nil {
		return DeliveryMaterial{}, false, err
	}
	if ctx.Err() != nil {
		return DeliveryMaterial{}, false, unavailable(ctx)
	}
	if status == http.StatusNotFound {
		if err := profileNotFound(raw, profileIdentityResource{resource: "configmaps", name: name}); !errors.Is(err, ErrProfileIdentityMismatch) {
			return DeliveryMaterial{}, false, err
		}
		return DeliveryMaterial{}, false, nil
	}
	material, err := decodeDeliveryMaterial(raw, namespace, name)
	return material, true, err
}

func decodeDeliveryMaterial(raw []byte, namespace, name string) (DeliveryMaterial, error) {
	identity, err := decodeCoreIdentity(raw, "ConfigMap")
	if err != nil || identity.name != name || identity.namespace != namespace {
		return DeliveryMaterial{}, ErrInvalidResponse
	}
	var immutable bool
	var data json.RawMessage
	var binaryData map[string][]byte
	if err := readObject(raw, map[string]any{"immutable": &immutable, "data": &data, "binaryData": &binaryData}); err != nil {
		return DeliveryMaterial{}, err
	}
	if identity.deletionTimestamp != nil || !immutable || len(binaryData) != 0 || len(data) == 0 {
		return DeliveryMaterial{}, ErrProfileIdentityMismatch
	}
	// Reject duplicate filenames and invalid Unicode without changing the bytes
	// of any file that will be hashed by the caller.
	canonical, err := jcs.Transform(data)
	clear(canonical)
	var files map[string]*string
	if err != nil || json.Unmarshal(data, &files) != nil {
		return DeliveryMaterial{}, ErrInvalidResponse
	}
	for _, file := range files {
		if file == nil {
			return DeliveryMaterial{}, ErrInvalidResponse
		}
	}
	config := files[workloaddelivery.ConfigFileName]
	ownerCA := files[workloaddelivery.OwnerCAFileName]
	if ownerCA != nil {
		if len(files) != 2 || config == nil || *config == "" || *ownerCA == "" {
			return DeliveryMaterial{}, ErrProfileIdentityMismatch
		}
		if len(*config) > workloaddelivery.MaxFileConfigBytes || len(*config)+len(*ownerCA) > maxDeliveryMaterialBytes {
			return DeliveryMaterial{}, ErrLimit
		}
		return DeliveryMaterial{Config: []byte(*config), OwnerCA: []byte(*ownerCA)}, nil
	}
	kanameCA := files[workloaddelivery.KanameCAFileName]
	vaultCA := files[workloaddelivery.VaultCAFileName]
	signingKey := files[workloaddelivery.SigningKeyFileName]
	if len(files) != 4 || config == nil || kanameCA == nil || vaultCA == nil || signingKey == nil ||
		*config == "" || *kanameCA == "" || *vaultCA == "" || *signingKey == "" {
		return DeliveryMaterial{}, ErrProfileIdentityMismatch
	}
	if len(*config) > workloaddelivery.MaxFileConfigBytes || len(*config)+len(*kanameCA)+len(*vaultCA)+len(*signingKey) > maxDeliveryMaterialBytes {
		return DeliveryMaterial{}, ErrLimit
	}
	return DeliveryMaterial{Config: []byte(*config), KanameCA: []byte(*kanameCA), VaultCA: []byte(*vaultCA), SigningKey: []byte(*signingKey)}, nil
}

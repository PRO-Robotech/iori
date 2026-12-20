// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ListVaultItems reads one authorized page of metadata in an exact Environment.
func (c *Client) ListVaultItems(ctx context.Context, kind, envID string, page CatalogPage) (proto.Message, ResponseMeta, error) {
	if (kind != "secret" && kind != "config") || !environmentID.MatchString(envID) {
		return nil, ResponseMeta{}, inputError("invalid Iori Vault list target")
	}
	query, err := page.query()
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	query.Set("environmentId", envID)
	collection := kind + "s"
	raw, meta, err := c.readWithRetry(ctx, "/iori/v1/"+collection, query, readRetryPolicy{vaultMetadata: true})
	if err != nil {
		return nil, meta, err
	}
	defer clear(raw)
	invalid := protocolError("invalid Iori Vault list response")
	var result proto.Message
	var items []*ioriv1.VaultItemMetadata
	var next *string
	if kind == "secret" {
		page := new(ioriv1.ListSecretsResponse)
		if wireJSON.Unmarshal(raw, page) != nil {
			return nil, meta, invalid
		}
		result, items, next = page, page.Secrets, page.NextPageToken
	} else {
		page := new(ioriv1.ListConfigsResponse)
		if wireJSON.Unmarshal(raw, page) != nil {
			return nil, meta, invalid
		}
		result, items, next = page, page.Configs, page.NextPageToken
	}
	var fields struct {
		Secrets       []vaultReadMetadataShape `json:"secrets"`
		Configs       []vaultReadMetadataShape `json:"configs"`
		NextPageToken json.RawMessage          `json:"nextPageToken"`
	}
	if json.Unmarshal(raw, &fields) != nil || len(items) > 100 ||
		(fields.NextPageToken != nil) != (next != nil) || (next != nil && !tokenValid(*next)) {
		return nil, meta, invalid
	}
	shapes := fields.Secrets
	if kind == "config" {
		shapes = fields.Configs
	}
	if shapes == nil || len(shapes) != len(items) {
		return nil, meta, invalid
	}
	for index, item := range items {
		if !shapes[index].matches(item, kind) || item.GetAddress().GetEnvironmentId() != envID {
			return nil, meta, invalid
		}
	}
	return result, meta, nil
}

// GetVaultItem returns verified metadata and, for an explicit Config read, its value map.
func (c *Client) GetVaultItem(ctx context.Context, kind, id string, includeValues bool) (*ioriv1.VaultItemMetadata, map[string]string, ResponseMeta, error) {
	if !vaultinput.ValidItemID(kind, id) || (includeValues && kind != "config") {
		return nil, nil, ResponseMeta{}, inputError("invalid Iori Vault item target")
	}
	path := "/iori/v1/" + kind + "s/" + id
	var raw []byte
	var meta ResponseMeta
	var err error
	if includeValues {
		raw, meta, err = c.doVault(ctx, http.MethodGet, path, url.Values{"includeValues": {"true"}}, nil, "")
	} else {
		raw, meta, err = c.readWithRetry(ctx, path, nil, readRetryPolicy{vaultMetadata: true})
	}
	if err != nil {
		return nil, nil, meta, err
	}
	defer clear(raw)
	invalid := protocolError("invalid Iori Vault item response")
	if kind == "secret" {
		item := new(ioriv1.VaultItemMetadata)
		var shape vaultReadMetadataShape
		if wireJSON.Unmarshal(raw, item) != nil || json.Unmarshal(raw, &shape) != nil || !shape.matches(item, kind) || item.GetId() != id {
			return nil, nil, meta, invalid
		}
		return item, nil, meta, nil
	}
	result := new(ioriv1.GetConfigResponse)
	var fields struct {
		Config vaultReadMetadataShape `json:"config"`
		Values json.RawMessage        `json:"values"`
	}
	defer func() { clear(fields.Values) }()
	if wireJSON.Unmarshal(raw, result) != nil || json.Unmarshal(raw, &fields) != nil ||
		!fields.Config.matches(result.GetConfig(), kind) || result.GetConfig().GetId() != id {
		return nil, nil, meta, invalid
	}
	if includeValues {
		if !validVaultReadValues(result.GetConfig(), result.GetValues()) {
			return nil, nil, meta, invalid
		}
		return result.GetConfig(), result.GetValues(), meta, nil
	}
	if fields.Values != nil {
		return nil, nil, meta, invalid
	}
	return result.GetConfig(), nil, meta, nil
}

// ReadVaultSecret requests the exact immutable version without an idempotency key.
func (c *Client) ReadVaultSecret(ctx context.Context, id string, version int64) (*ioriv1.VaultItemMetadata, map[string]string, ResponseMeta, error) {
	if !vaultinput.ValidItemID("secret", id) || version < 1 {
		return nil, nil, ResponseMeta{}, inputError("invalid Iori secret ID or version")
	}
	body := []byte(`{"version":"` + strconv.FormatInt(version, 10) + `"}`)
	raw, meta, err := c.doVault(ctx, http.MethodPost, "/iori/v1/secrets/"+id+":readValue", nil, body, "")
	if err != nil {
		return nil, nil, meta, err
	}
	defer clear(raw)
	result := new(ioriv1.ReadSecretValueResponse)
	var fields struct {
		Secret vaultReadMetadataShape `json:"secret"`
	}
	if wireJSON.Unmarshal(raw, result) != nil || json.Unmarshal(raw, &fields) != nil || !fields.Secret.matches(result.GetSecret(), "secret") ||
		result.GetSecret().GetId() != id || result.GetSecret().GetVersion() != version || !validVaultReadValues(result.GetSecret(), result.GetValues()) {
		return nil, nil, meta, protocolError("invalid Iori secret value response")
	}
	return result.GetSecret(), result.GetValues(), meta, nil
}

type vaultReadMetadataShape struct {
	Version   json.RawMessage `json:"version"`
	DeletedAt json.RawMessage `json:"deletedAt"`
}

func (shape vaultReadMetadataShape) matches(item *ioriv1.VaultItemMetadata, kind string) bool {
	return validVaultMetadata(item, kind) && item.GetDeletedAt() == nil && shape.DeletedAt == nil && canonicalNumber(shape.Version, item.GetVersion())
}

func validVaultMetadata(item *ioriv1.VaultItemMetadata, kind string) bool {
	if item.GetKind() != kind || !vaultinput.ValidItemID(kind, item.GetId()) || !completeAddress(item.GetAddress()) ||
		!nameform.OK(item.GetName()) || item.GetVersion() < 1 || item.GetCreatedAt().CheckValid() != nil ||
		item.GetUpdatedAt().CheckValid() != nil || (item.GetDeletedAt() != nil && item.GetDeletedAt().CheckValid() != nil) || len(item.GetKeys()) == 0 ||
		(item.GetRegistration() != "pending" && item.GetRegistration() != "registered") {
		return false
	}
	for index, key := range item.GetKeys() {
		if !vaultinput.ValidKey(key) || (index > 0 && item.Keys[index-1] >= key) {
			return false
		}
	}
	return true
}

func validVaultReadValues(item *ioriv1.VaultItemMetadata, values map[string]string) bool {
	return item.GetRegistration() == "registered" && slices.Equal(item.GetKeys(), slices.Sorted(maps.Keys(values)))
}

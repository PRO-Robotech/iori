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
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const vaultReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.VaultItemMutationReceipt"

// VaultWrite binds the encoded body and target of one Vault mutation.
type VaultWrite struct {
	method, path string
	query        url.Values
	body         []byte
	keys         []string
}

// PrepareVaultWrite validates and encodes the bytes used for both the local
// intent fingerprint and the HTTPS request.
func PrepareVaultWrite(input vaultinput.Input) (VaultWrite, error) {
	if err := vaultinput.Validate(input); err != nil {
		return VaultWrite{}, inputError(err.Error())
	}
	write := VaultWrite{path: "/iori/v1/" + input.Kind + "s"}
	var payload any
	switch input.Operation {
	case "create":
		write.method = http.MethodPost
		payload = struct {
			EnvironmentID string            `json:"environmentId"`
			Name          string            `json:"name,omitempty"`
			Values        map[string]string `json:"values"`
		}{EnvironmentID: input.TargetID, Name: input.Name, Values: input.Values}
	case "update":
		write.method = http.MethodPatch
		write.path += "/" + input.TargetID
		payload = struct {
			ExpectedVersion string            `json:"expectedVersion"`
			Values          map[string]string `json:"values"`
		}{ExpectedVersion: strconv.FormatInt(input.ExpectedVersion, 10), Values: input.Values}
	case "delete":
		write.method = http.MethodDelete
		write.path += "/" + input.TargetID
		write.query = url.Values{"expectedVersion": {strconv.FormatInt(input.ExpectedVersion, 10)}}
		return write, nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return VaultWrite{}, inputError("invalid Iori Vault request size or encoding")
	}
	defer clear(raw)
	body, err := jcs.Transform(raw)
	if err != nil || len(body) > maxRequestBytes {
		clear(body)
		return VaultWrite{}, inputError("invalid Iori Vault request size or encoding")
	}
	write.body = body
	write.keys = slices.Sorted(maps.Keys(input.Values))
	return write, nil
}

// Body returns the bytes owned by this request. The caller may clear them
// after this request has finished.
func (w VaultWrite) Body() []byte { return w.body }

// MatchesKeys compares returned metadata to the submitted document for
// create/update. Delete retains the key names of the retired version.
func (w VaultWrite) MatchesKeys(keys []string) bool {
	return w.method == http.MethodDelete || slices.Equal(w.keys, keys)
}

// Request identifies the exact method and request target in the journal.
func (w VaultWrite) Request() (method, target string) {
	if query := w.query.Encode(); query != "" {
		return w.method, w.path + "?" + query
	}
	return w.method, w.path
}

func (c *Client) WriteVaultItem(
	ctx context.Context, write VaultWrite, idempotencyKey string,
) (*operation.Operation, ResponseMeta, error) {
	if write.method == "" || !idempotency.MatchString(idempotencyKey) {
		return nil, ResponseMeta{}, inputError("invalid Iori Vault mutation or idempotency key")
	}
	raw, meta, err := c.doVault(ctx, write.method, write.path, write.query, write.body, idempotencyKey)
	if err != nil {
		return nil, meta, err
	}
	defer clear(raw)
	op, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	return op, meta, nil
}

// DecodeVaultReceipt checks the closed operation type and its original actor.
// The caller also checks the resource and result against its saved intent.
func DecodeVaultReceipt(op *operation.Operation, subjectID string) (*ioriv1.VaultItemMutationReceipt, error) {
	kind, id, found := strings.Cut(subjectID, ":")
	if !found || op.GetPrincipalId() != id || op.GetPrincipalType() != kind {
		return nil, protocolError("invalid Iori Vault operation receipt")
	}
	return parseVaultReceipt(op)
}

func parseVaultReceipt(op *operation.Operation) (*ioriv1.VaultItemMutationReceipt, error) {
	invalid := protocolError("invalid Iori Vault operation receipt")
	receipt := new(ioriv1.VaultItemMutationReceipt)
	response := op.GetResponse()
	principal := op.GetPrincipalType()
	if !validOperationEnvelope(op) || !kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() ||
		(principal != "user" && principal != "service_account") ||
		response.GetTypeUrl() != vaultReceiptType || response.UnmarshalTo(receipt) != nil ||
		receipt.GetCommittedAt().CheckValid() != nil {
		return nil, invalid
	}
	at := receipt.GetCommittedAt().AsTime()
	item := receipt.GetItem()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) ||
		!validVaultMetadata(item, item.GetKind()) {
		return nil, invalid
	}
	switch receipt.GetResult() {
	case "created":
		if item.GetVersion() != 1 || item.GetRegistration() != "pending" || item.GetDeletedAt() != nil {
			return nil, invalid
		}
	case "updated":
		if item.GetRegistration() != "registered" || item.GetDeletedAt() != nil {
			return nil, invalid
		}
	case "deleted":
		if item.GetRegistration() != "registered" || item.GetDeletedAt().CheckValid() != nil {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	return receipt, nil
}

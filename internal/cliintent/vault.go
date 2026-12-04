// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/corelib/validate"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	vaultKeySize      = sha256.Size
	vaultBodyDomain   = "iori/cli/vault/body/v1\x00"
	vaultRecordDomain = "iori/cli/vault/record/v1\x00"
)

var vaultDigest = regexp.MustCompile(`^hmac-sha256:[0-9a-f]{64}$`)

// VaultMutation identifies the original target and the values file used for replay.
type VaultMutation struct {
	Action          string `json:"action"`
	EnvironmentID   string `json:"environmentId,omitempty"`
	ItemID          string `json:"itemId,omitempty"`
	Name            string `json:"name,omitempty"`
	ExpectedVersion int64  `json:"expectedVersion,omitempty"`
	ValuesPath      string `json:"valuesPath,omitempty"`
}

// VaultReceipt pins the scope, version and key names returned by the first confirmed operation.
type VaultReceipt struct {
	ItemID     string `json:"itemId"`
	Name       string `json:"name"`
	Version    int64  `json:"version"`
	Target     Target `json:"target"`
	KeysSHA256 string `json:"keysSha256"`
}

// CreateVault durably records a Vault mutation before its request is sent.
// Body is the exact encoded request body, empty for delete.
func CreateVault(ctx context.Context, path string, kind Kind, origin string, actor Actor, mutation VaultMutation, body []byte) (*Journal, error) {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || !mutation.acceptsBody(body) {
		return nil, ErrInvalidRecord
	}
	if mutation.ValuesPath != "" {
		mutation.ValuesPath, err = filepath.Abs(mutation.ValuesPath)
		if err != nil {
			return nil, ErrInvalidRecord
		}
	}
	method, route, ok := mutation.route(kind)
	if !ok {
		return nil, ErrInvalidRecord
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrStorage
	}
	key, err := loadVaultKey(ctx, true)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	intent := Intent{
		Version: vaultVersion, EncodingVersion: EncodingVersion, Kind: kind,
		Origin: canonicalOrigin, Actor: actor, Method: method, Path: route,
		IdempotencyKey: id.String(), Vault: &mutation,
	}
	intent.BodyHMAC = intent.vaultBodyMAC(key, body)
	return create(ctx, path, intent, key)
}

func (i Intent) validVault() bool {
	if i.Vault == nil || i.Reservation != nil || i.Target != (Target{}) || i.Source != (Source{}) ||
		i.WritePrecondition != "" || i.BodySHA256 != "" || !vaultDigest.MatchString(i.BodyHMAC) {
		return false
	}
	method, path, ok := i.Vault.route(i.Kind)
	return ok && method == i.Method && path == i.Path
}

func (m VaultMutation) acceptsBody(body []byte) bool {
	if m.Action == "delete" {
		return len(body) == 0
	}
	return len(body) > 0 && len(body) <= maxBodyBytes
}

func (m VaultMutation) route(kind Kind) (method, path string, ok bool) {
	if kind != Secret && kind != Config {
		return "", "", false
	}
	collection := "/iori/v1/" + string(kind) + "s"
	if m.Action == "create" {
		return http.MethodPost, collection, environmentID.MatchString(m.EnvironmentID) &&
			m.ItemID == "" && m.ExpectedVersion == 0 && validate.NameOnCreate("name", m.Name) == nil && validAbsolutePath(m.ValuesPath)
	}
	if m.EnvironmentID != "" || m.Name != "" || m.ExpectedVersion <= 0 || !vaultinput.ValidItemID(string(kind), m.ItemID) {
		return "", "", false
	}
	item := collection + "/" + m.ItemID
	switch m.Action {
	case "update":
		return http.MethodPatch, item, validAbsolutePath(m.ValuesPath)
	case "delete":
		return http.MethodDelete, item + "?expectedVersion=" + strconv.FormatInt(m.ExpectedVersion, 10), m.ValuesPath == ""
	default:
		return "", "", false
	}
}

func (m *VaultMutation) matchesReceipt(kind Kind, receipt *VaultReceipt) bool {
	if m == nil || receipt == nil || !receipt.Target.valid() || !vaultinput.ValidItemID(string(kind), receipt.ItemID) ||
		validate.Name("name", receipt.Name) != nil || !sha256Digest.MatchString(receipt.KeysSHA256) {
		return false
	}
	switch m.Action {
	case "create":
		return receipt.Target.EnvironmentID == m.EnvironmentID && receipt.Version == 1 &&
			receipt.Name == validate.NameOrDefault(m.Name, receipt.ItemID)
	case "update":
		// Earlier reserved versions can remain uncommitted.
		return receipt.ItemID == m.ItemID && receipt.Version > m.ExpectedVersion
	case "delete":
		return receipt.ItemID == m.ItemID && receipt.Version == m.ExpectedVersion
	default:
		return false
	}
}

// CheckVaultReceipt verifies a server receipt against the saved request and any
// already confirmed outcome.
func (r Record) CheckVaultReceipt(operationID string, value *ioriv1.VaultItemMutationReceipt) error {
	_, err := r.vaultReceipt(operationID, value, "")
	return err
}

func (r Record) vaultReceipt(operationID string, value *ioriv1.VaultItemMutationReceipt, requestID string) (Receipt, error) {
	item := value.GetItem()
	if r.Vault == nil || item == nil || item.GetKind() != string(r.Kind) {
		return Receipt{}, ErrInvalidReceipt
	}
	switch r.Vault.Action {
	case "create":
		if value.GetResult() != "created" || item.GetRegistration() != "pending" || item.GetDeletedAt() != nil {
			return Receipt{}, ErrInvalidReceipt
		}
	case "update":
		if value.GetResult() != "updated" || item.GetRegistration() != "registered" || item.GetDeletedAt() != nil {
			return Receipt{}, ErrInvalidReceipt
		}
	case "delete":
		if value.GetResult() != "deleted" || item.GetRegistration() != "registered" || !item.GetDeletedAt().IsValid() {
			return Receipt{}, ErrInvalidReceipt
		}
	default:
		return Receipt{}, ErrInvalidReceipt
	}
	keysDigest, err := vaultReceiptKeyDigest(item.GetKeys())
	if err != nil {
		return Receipt{}, err
	}
	receipt := Receipt{OperationID: operationID, RequestID: requestID, Vault: &VaultReceipt{
		ItemID: item.GetId(), Name: item.GetName(), Version: item.GetVersion(),
		Target: TargetFrom(item.GetAddress()), KeysSHA256: keysDigest,
	}}
	if !receipt.valid(r.Intent) || (r.Receipt != nil && !r.Receipt.sameOutcome(receipt)) {
		return Receipt{}, ErrInvalidReceipt
	}
	return receipt, nil
}

func vaultReceiptKeyDigest(keys []string) (string, error) {
	if len(keys) == 0 {
		return "", ErrInvalidReceipt
	}
	for index, key := range keys {
		if !vaultinput.ValidKey(key) || (index > 0 && keys[index-1] >= key) {
			return "", ErrInvalidReceipt
		}
	}
	return fingerprint([]byte(strings.Join(keys, "\x00"))), nil
}

func (r Receipt) sameOutcome(other Receipt) bool {
	if r.OperationID != other.OperationID || r.Revision != other.Revision || r.ReservationTarget != other.ReservationTarget {
		return false
	}
	if r.Vault == nil || other.Vault == nil {
		return r.Vault == other.Vault
	}
	return *r.Vault == *other.Vault
}

func (i Intent) vaultBodyMAC(key [vaultKeySize]byte, body []byte) string {
	return vaultMAC(key, vaultBodyDomain+i.IdempotencyKey+"\x00", body)
}

func (r Record) vaultMAC(key [vaultKeySize]byte) (string, error) {
	r.RecordHMAC = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return "", ErrInvalidRecord
	}
	return vaultMAC(key, vaultRecordDomain, raw), nil
}

func vaultMAC(key [vaultKeySize]byte, domain string, raw []byte) string {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write(raw)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package vaultinput validates Vault mutations and computes their keyed replay fingerprints.
package vaultinput

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate"
	"github.com/gowebpki/jcs"
)

const (
	ruleVersionV1      int64 = 1
	currentRuleVersion       = ruleVersionV1
	// The public body is capped at 256 KiB. A field entry takes at least seven
	// JSON bytes including its separator. Bound direct callers before hashing.
	maxValuesBytes = 256 << 10
	maxEntries     = maxValuesBytes / 7
	memberOverhead = 6 // Quotes, colon and separator, outside the key and value text.
	macDomain      = "iori/vault-mutation\x00"
)

var (
	environmentIDPattern = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	secretIDPattern      = regexp.MustCompile(`^ise-[0-9a-hjkmnp-tv-z]{17}$`)
	configIDPattern      = regexp.MustCompile(`^icf-[0-9a-hjkmnp-tv-z]{17}$`)
	keyPattern           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

	// ErrUnavailable covers missing replay rules, keys and failed canonicalization.
	ErrUnavailable = errors.New("vault input fingerprint is unavailable")
)

// Input is the request-scoped client intent. TargetID is the Environment for
// create and the Vault item for update or delete. An empty Name selects the
// server-generated name. Values are retained by the caller only for this request.
type Input struct {
	Kind            string
	Operation       string
	TargetID        string
	Name            string
	ExpectedVersion int64
	Values          map[string]string
}

// Digest is the durable replay fact and sorted names of client keys.
type Digest struct {
	KeyID       string
	RuleVersion int64
	MAC         [sha256.Size]byte
	Keys        []string
}

// Violation describes invalid input using fixed messages and field pointers.
type Violation struct {
	Field       string
	Reason      string
	Description string
}

func (v *Violation) Error() string { return v.Description }

// KeyRing handles new requests with the active key and retains old keys for replay.
type KeyRing struct {
	active string
	keys   map[string][]byte
}

// NewKeyRing makes a private copy of the supplied Vault fingerprint keys.
func NewKeyRing(active string, keys map[string][]byte) (*KeyRing, error) {
	secrets := make(map[string][]byte, len(keys))
	for id, key := range keys {
		if !keyPattern.MatchString(id) || len(key) < sha256.Size {
			return nil, errors.New("invalid Vault input fingerprint key configuration")
		}
		secrets[id] = slices.Clone(key)
	}
	if _, ok := secrets[active]; !ok {
		return nil, errors.New("active Vault input fingerprint key is missing")
	}
	return &KeyRing{active: active, keys: secrets}, nil
}

// UsesKeyMaterial reports exact reuse of an active or retained key. It is
// used to keep durable request fingerprints separate from shared wire proofs.
func (k *KeyRing) UsesKeyMaterial(material []byte) bool {
	if k != nil {
		for _, key := range k.keys {
			if hmac.Equal(key, material) {
				return true
			}
		}
	}
	return false
}

// Digest fingerprints a new request with the current rules and active key.
func (k *KeyRing) Digest(input Input) (Digest, error) {
	if k == nil {
		return Digest{}, ErrUnavailable
	}
	mac, err := k.MAC(input, currentRuleVersion, k.active)
	if err != nil {
		return Digest{}, err
	}
	return Digest{
		KeyID: k.active, RuleVersion: currentRuleVersion, MAC: mac, Keys: slices.Sorted(maps.Keys(input.Values)),
	}, nil
}

// MAC fingerprints a request with precisely the saved rule version and key ID.
func (k *KeyRing) MAC(input Input, ruleVersion int64, keyID string) ([sha256.Size]byte, error) {
	if k == nil || ruleVersion != ruleVersionV1 {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	key, ok := k.keys[keyID]
	if !ok {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	if err := validateV1(input); err != nil {
		return [sha256.Size]byte{}, err
	}
	var version string
	if input.ExpectedVersion != 0 {
		// JCS numbers use IEEE 754. A decimal string preserves every int64 value.
		version = strconv.FormatInt(input.ExpectedVersion, 10)
	}
	body := struct {
		ExpectedVersion string            `json:"expectedVersion,omitempty"`
		KeyID           string            `json:"keyId"`
		Kind            string            `json:"kind"`
		Name            string            `json:"name,omitempty"`
		Operation       string            `json:"operation"`
		RuleVersion     int64             `json:"ruleVersion"`
		TargetID        string            `json:"targetId"`
		Values          map[string]string `json:"values,omitempty"`
	}{
		ExpectedVersion: version, KeyID: keyID, Kind: input.Kind, Name: input.Name, Operation: input.Operation,
		RuleVersion: ruleVersion, TargetID: input.TargetID, Values: input.Values,
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	canonical, err := jcs.Transform(encoded)
	clear(encoded)
	if err != nil {
		return [sha256.Size]byte{}, ErrUnavailable
	}
	hash := hmac.New(sha256.New, key)
	_, _ = hash.Write([]byte(macDomain))
	_, _ = hash.Write(canonical)
	clear(canonical)
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// Matches compares an input against a saved fingerprint in constant time.
func (k *KeyRing) Matches(input Input, saved Digest) (bool, error) {
	actual, err := k.MAC(input, saved.RuleVersion, saved.KeyID)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(actual[:], saved.MAC[:]) == 1, nil
}

// ValidItemID checks a canonical item ID of the given kind.
func ValidItemID(kind, id string) bool {
	switch kind {
	case "secret":
		return secretIDPattern.MatchString(id)
	case "config":
		return configIDPattern.MatchString(id)
	default:
		return false
	}
}

// ValidKey checks the API key form and reserves the internal marker namespaces.
func ValidKey(key string) bool {
	return !strings.HasPrefix(key, "_iori_operation_") && !strings.HasPrefix(key, "__iori_") && keyPattern.MatchString(key)
}

// Validate checks a new mutation using the current input rules.
func Validate(input Input) error { return validateV1(input) }

func validateV1(input Input) error {
	if input.Kind != "secret" && input.Kind != "config" {
		return &Violation{Field: "/kind", Reason: "FORMAT", Description: "use secret or config"}
	}
	switch input.Operation {
	case "create":
		if !environmentIDPattern.MatchString(input.TargetID) {
			return &Violation{Field: "/environmentId", Reason: "FORMAT", Description: "invalid environment ID"}
		}
		if validate.NameOnCreate("name", input.Name) != nil {
			return &Violation{Field: "/name", Reason: "FORMAT", Description: "use a valid resource name"}
		}
		if input.ExpectedVersion != 0 {
			return &Violation{Field: "/expectedVersion", Reason: "FORMAT", Description: "omit version on create"}
		}
	case "update", "delete":
		if !ValidItemID(input.Kind, input.TargetID) {
			return &Violation{Field: "/" + input.Kind + "Id", Reason: "FORMAT", Description: "invalid Vault item ID"}
		}
		if input.ExpectedVersion <= 0 {
			return &Violation{Field: "/expectedVersion", Reason: "FORMAT", Description: "provide a positive version"}
		}
		if input.Name != "" {
			return &Violation{Field: "/name", Reason: "FORMAT", Description: "specify a name only on create"}
		}
	default:
		return &Violation{Field: "/operation", Reason: "FORMAT", Description: "use create, update or delete"}
	}
	if input.Operation == "delete" {
		if len(input.Values) != 0 {
			return &Violation{Field: "/values", Reason: "FORMAT", Description: "omit values on delete"}
		}
		return nil
	}
	return validateValues(input.Values)
}

func validateValues(values map[string]string) error {
	if len(values) == 0 {
		return &Violation{Field: "/values", Reason: "FORMAT", Description: "provide a nonempty document"}
	}
	if len(values) > maxEntries {
		return &Violation{Field: "/values", Reason: "FORMAT", Description: "document exceeds the size limit"}
	}
	// Account for the minimum JSON entry overhead in addition to raw UTF-8.
	remaining := maxValuesBytes - 1 - memberOverhead*len(values)
	for key, value := range values {
		if !ValidKey(key) {
			return &Violation{Field: "/values", Reason: "FORMAT", Description: "use valid Vault item keys"}
		}
		remaining -= len(key)
		if len(value) > remaining {
			return &Violation{Field: "/values", Reason: "FORMAT", Description: "document exceeds the size limit"}
		}
		remaining -= len(value)
		if !utf8.ValidString(value) {
			return &Violation{Field: "/values", Reason: "FORMAT", Description: "provide UTF-8 string values"}
		}
	}
	return nil
}

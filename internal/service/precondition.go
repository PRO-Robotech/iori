// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/store"
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// PreconditionKeys signs the current base while retaining keys for prior receipts.
type PreconditionKeys struct {
	active  string
	secrets map[string][]byte
}

func NewPreconditionKeys(active string, secrets map[string][]byte) (*PreconditionKeys, error) {
	keys := make(map[string][]byte, len(secrets))
	for id, secret := range secrets {
		if !keyIDPattern.MatchString(id) || len(secret) < 32 {
			return nil, fmt.Errorf("invalid precondition key configuration")
		}
		keys[id] = append([]byte(nil), secret...)
	}
	if _, found := keys[active]; !found {
		return nil, fmt.Errorf("active precondition key is missing")
	}
	return &PreconditionKeys{active: active, secrets: keys}, nil
}

type preconditionBase struct {
	Scope    store.Address `json:"scope"`
	Revision int64         `json:"revision"`
}

func (k *PreconditionKeys) sign(scope store.Address, revision int64) (string, error) {
	body, err := json.Marshal(preconditionBase{Scope: scope, Revision: revision})
	if err != nil {
		return "", err
	}
	prefix := "v1." + k.active + "." + base64.RawURLEncoding.EncodeToString(body)
	return prefix + "." + base64.RawURLEncoding.EncodeToString(mac(k.secrets[k.active], prefix)), nil
}

func (k *PreconditionKeys) open(token string, scope store.Address) (int64, bool) {
	const limit = 2048
	if len(token) > limit {
		return 0, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "v1" {
		return 0, false
	}
	secret, found := k.secrets[parts[1]]
	if !found {
		return 0, false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
	if err != nil || !hmac.Equal(signature, mac(secret, strings.Join(parts[:3], "."))) {
		return 0, false
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return 0, false
	}
	var base preconditionBase
	if err := json.Unmarshal(body, &base); err != nil || base.Scope != scope || base.Revision < 0 {
		return 0, false
	}
	return base.Revision, true
}

func mac(secret []byte, body string) []byte {
	hash := hmac.New(sha256.New, secret)
	_, _ = hash.Write([]byte("iori/write-precondition\x00"))
	_, _ = hash.Write([]byte(body))
	return hash.Sum(nil)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoInline pins the JWT authentication mount and role for a protected route.
type OpenBaoInline struct {
	AuthMount string `json:"authMount"`
	Role      string `json:"role"`
}

// Valid accepts only single literal segments for the mount and role.
func (c OpenBaoInline) Valid() bool {
	return vaultkv.ValidOpenBaoJWTLogin(c.AuthMount, c.Role)
}

func (c *OpenBaoInline) pinned() (*OpenBaoInline, bool) {
	if c == nil {
		return nil, true
	}
	inline := *c
	if !inline.Valid() {
		return nil, false
	}
	return &inline, true
}

func (c OpenBaoInline) setHeaders(headers http.Header, original []byte) {
	headers.Set("X-Vault-Inline-Auth-Path", "auth/"+c.AuthMount+"/login")
	headers.Set("X-Vault-Inline-Auth-Parameter-JWT", inlineParameter("jwt", string(original)))
	headers.Set("X-Vault-Inline-Auth-Parameter-Role", inlineParameter("role", c.Role))
}

func inlineParameter(key, value string) string {
	parameter := struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}{Key: key, Value: value}
	wire, _ := json.Marshal(parameter)
	defer clear(wire)
	return base64.RawURLEncoding.EncodeToString(wire)
}

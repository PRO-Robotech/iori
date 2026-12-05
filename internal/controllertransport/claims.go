// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertransport

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

var controllerJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// matchesCandidate keeps a misconfigured source from presenting another account
// or controller. Iori verifies the original JWT and matches its subject to the
// verified mTLS certificate profile at the private listener.
func (c controllerCredential) matchesCandidate(raw string) bool {
	if len(raw) > ioriclient.MaxOriginalBearerBytes || !controllerJWT.MatchString(raw) {
		return false
	}
	_, remainder, _ := strings.Cut(raw, ".")
	payload, _, _ := strings.Cut(remainder, ".")
	claimBytes, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || !utf8.Valid(claimBytes) {
		return false
	}
	claims, ok := decodeCandidateClaims(claimBytes)
	return ok && claims.text("sub") == c.controllerID && claims.text("kaname_principal_id") == c.controllerID &&
		claims.text("kaname_principal_type") == "service_account" && claims.text("kaname_account_id") == c.accountID &&
		claims.text("kaname_active_account") == c.accountID && claims.hasAudience(c.audience)
}

type candidateClaims map[string]json.RawMessage

func (claims candidateClaims) text(key string) string {
	var text string
	_ = json.Unmarshal(claims[key], &text)
	return text
}

func (claims candidateClaims) hasAudience(audience string) bool {
	if claims.text("aud") == audience {
		return true
	}
	var audiences []string
	return json.Unmarshal(claims["aud"], &audiences) == nil && slices.Contains(audiences, audience)
}

func decodeCandidateClaims(raw []byte) (candidateClaims, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	claims := make(candidateClaims)
	for decoder.More() {
		key, err := decoder.Token()
		name, isString := key.(string)
		if err != nil || !isString {
			return nil, false
		}
		if _, exists := claims[name]; exists {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		claims[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return claims, true
}

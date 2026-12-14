// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"
)

const maxKanameTokenReply = 64 << 10

func readKanameToken(ctx context.Context, response *http.Response) (string, error) {
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusBadRequest {
		return "", ErrKanameUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return "", ErrKanameUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxKanameTokenReply+1))
	defer clear(body)
	if err != nil || len(body) > maxKanameTokenReply || ctx.Err() != nil {
		return "", ErrKanameUnavailable
	}
	fields, ok := kanameReplyObject(body)
	defer func() {
		for _, value := range fields {
			clear(value)
		}
	}()
	if !ok {
		return "", ErrKanameUnavailable
	}
	if response.StatusCode == http.StatusBadRequest {
		if len(fields) == 1 && kanameReplyString(fields["error"]) == "invalid_grant" {
			return "", ErrInvalidCredential
		}
		return "", ErrKanameUnavailable
	}
	var expiresIn int64
	if json.Unmarshal(fields["expires_in"], &expiresIn) != nil || expiresIn <= 0 ||
		kanameReplyString(fields["token_type"]) != "Bearer" {
		return "", ErrKanameUnavailable
	}
	for field, raw := range fields {
		switch field {
		case "access_token", "token_type", "expires_in":
		case "scope":
			if kanameReplyString(raw) != "openid" {
				return "", ErrKanameUnavailable
			}
		case "refresh_token":
			// The code lane can return a refresh token. Keep it out of the grant.
			if len(raw) <= 2 || raw[0] != '"' {
				return "", ErrKanameUnavailable
			}
		default:
			return "", ErrKanameUnavailable
		}
	}
	bearer := kanameReplyString(fields["access_token"])
	if bearer == "" {
		return "", ErrKanameUnavailable
	}
	return bearer, nil
}

func kanameReplyObject(body []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, 5)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || len(fields) == 5 {
			return fields, false
		}
		if _, repeated := fields[name]; repeated {
			return fields, false
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return fields, false
		}
		fields[name] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return fields, false
	}
	_, err := decoder.Token()
	return fields, err == io.EOF
}

func kanameReplyString(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

// The installed confidential client issues for one audience. The general CLI
// verifier checks membership, so the bridge additionally checks cardinality.
func exactKanameAudience(bearer, want string) bool {
	_, tail, _ := strings.Cut(bearer, ".")
	payload, _, _ := strings.Cut(tail, ".")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return false
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(decoded, &claims) != nil {
		return false
	}
	if kanameReplyString(claims["aud"]) == want {
		return true
	}
	var audiences []string
	return json.Unmarshal(claims["aud"], &audiences) == nil && len(audiences) == 1 && audiences[0] == want
}

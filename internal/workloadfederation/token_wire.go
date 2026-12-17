// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	maxFederatedAssertionBytes = 16 << 10
	maxTokenResponseBytes      = ioriclient.MaxOriginalBearerBytes + 1024
)

var tokenCompact = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

type tokenReply struct {
	bearer   string
	lifetime time.Duration
}

func newTokenHTTPClient(config TokenConfig) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Timeout: config.Timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: config.Timeout}).DialContext,
			TLSClientConfig: &tls.Config{
				RootCAs: config.RootCAs.Clone(), MinVersion: tls.VersionTLS12,
			},
			TLSHandshakeTimeout:    config.Timeout,
			ResponseHeaderTimeout:  config.Timeout,
			MaxResponseHeaderBytes: 16 << 10,
			Protocols:              protocols,
			DisableKeepAlives:      true,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func tokenFormPrefix(audience string) string {
	return url.Values{
		"grant_type": {tokenpolicy.GrantTypeJWTBearer},
		"audience":   {audience},
	}.Encode() + "&assertion="
}

func (c *TokenClient) issueToken(ctx context.Context, assertion []byte) (tokenReply, prepareTokenReason, error) {
	body := make([]byte, len(c.form)+len(assertion))
	defer clear(body)
	copy(body, c.form)
	// Compact JWS uses only unescaped URL form bytes. Keep the original
	// assertion segments intact, including the issuer's exact serialization.
	copy(body[len(c.form):], assertion)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return tokenReply{}, prepareTokenKanameRequest, access.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := c.http.Do(request)
	if err != nil {
		return tokenReply{}, prepareTokenKanameRequest, access.ErrUnavailable
	}
	defer response.Body.Close()
	if ctx.Err() != nil {
		return tokenReply{}, prepareTokenKanameRequest, access.ErrUnavailable
	}
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return tokenReply{}, prepareTokenKaname401, access.ErrUnauthenticated
	case http.StatusOK:
	default:
		return tokenReply{}, prepareTokenKanameStatus, access.ErrUnavailable
	}
	contentType := response.Header.Values("Content-Type")
	if len(contentType) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > int64(maxTokenResponseBytes) {
		return tokenReply{}, prepareTokenOAuthResponse, access.ErrUnavailable
	}
	media, parameters, err := mime.ParseMediaType(contentType[0])
	if err != nil || media != "application/json" || len(parameters) != 0 {
		return tokenReply{}, prepareTokenOAuthResponse, access.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(maxTokenResponseBytes)+1))
	defer clear(raw)
	if err != nil || len(raw) > maxTokenResponseBytes || ctx.Err() != nil {
		return tokenReply{}, prepareTokenOAuthResponse, access.ErrUnavailable
	}
	reply, ok := parseTokenResponse(raw)
	if !ok {
		return tokenReply{}, prepareTokenOAuthResponse, access.ErrUnavailable
	}
	return reply, "", nil
}

func parseTokenResponse(raw []byte) (tokenReply, bool) {
	if !utf8.Valid(raw) {
		return tokenReply{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return tokenReply{}, false
	}
	fields := make(map[string]json.Token, 4)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return tokenReply{}, false
		}
		switch name {
		case "access_token", "token_type", "expires_in", "scope":
		default:
			return tokenReply{}, false
		}
		if _, seen := fields[name]; seen {
			return tokenReply{}, false
		}
		value, err := decoder.Token()
		if err != nil {
			return tokenReply{}, false
		}
		fields[name] = value
	}
	if last, err := decoder.Token(); err != nil || last != json.Delim('}') {
		return tokenReply{}, false
	}
	if _, err := decoder.Token(); err != io.EOF || len(fields) != 4 {
		return tokenReply{}, false
	}
	bearer, bearerOK := fields["access_token"].(string)
	kind, kindOK := fields["token_type"].(string)
	scope, scopeOK := fields["scope"].(string)
	expires, expiresOK := fields["expires_in"].(json.Number)
	if !bearerOK || !kindOK || !scopeOK || !expiresOK || kind != "Bearer" || scope != "" ||
		len(bearer) > ioriclient.MaxOriginalBearerBytes || !tokenCompact.MatchString(bearer) {
		return tokenReply{}, false
	}
	seconds, err := expires.Int64()
	if err != nil || seconds <= 0 || seconds > int64(tokenpolicy.MaxTokenTTL/time.Second) {
		return tokenReply{}, false
	}
	return tokenReply{bearer: bearer, lifetime: time.Duration(seconds) * time.Second}, true
}

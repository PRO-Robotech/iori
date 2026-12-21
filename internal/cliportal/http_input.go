// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/httpbody"
)

const maxPortalInput = 4 << 10

func readPortalBody(w http.ResponseWriter, r *http.Request, want string) ([]byte, error) {
	content := r.Header.Values("Content-Type")
	// Keep the original body on the request for its caller to close.
	bounded := *r
	if len(content) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || httpbody.Cap(w, &bounded, maxPortalInput) {
		return nil, ErrInvalidSessionRequest
	}
	kind, params, err := mime.ParseMediaType(content[0])
	if err != nil || kind != want || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "UTF-8"))) {
		return nil, ErrInvalidSessionRequest
	}
	data, err := io.ReadAll(bounded.Body)
	if err != nil || !utf8.Valid(data) {
		return nil, ErrInvalidSessionRequest
	}
	return data, nil
}

func readSessionJSON(w http.ResponseWriter, r *http.Request, allowed ...string) (map[string]string, error) {
	data, err := readPortalBody(w, r, "application/json")
	if err != nil {
		return nil, err
	}
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrInvalidSessionRequest
	}
	fields := make(map[string]string, len(allowed))
	for decoder.More() {
		token, err := decoder.Token()
		name, named := token.(string)
		if err != nil || !named || !slices.Contains(allowed, name) {
			return nil, ErrInvalidSessionRequest
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, ErrInvalidSessionRequest
		}
		token, err = decoder.Token()
		value, text := token.(string)
		if err != nil || !text {
			return nil, ErrInvalidSessionRequest
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrInvalidSessionRequest
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidSessionRequest
	}
	return fields, nil
}

func readOAuthCallback(query string) (url.Values, error) {
	values, err := readForm(query, "state", "code", "scope", "error", "error_description", "error_uri")
	if err != nil || !isSessionToken(values.Get("state")) {
		return nil, ErrInvalidSessionRequest
	}
	if values.Has("code") {
		if values.Get("code") == "" || len(values) != 2 && (len(values) != 3 || values.Get("scope") != kanameScope) {
			return nil, ErrInvalidSessionRequest
		}
	} else if values.Get("error") == "" || values.Has("scope") {
		return nil, ErrInvalidSessionRequest
	}
	return values, nil
}

func readApproval(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	data, err := readPortalBody(w, r, "application/x-www-form-urlencoded")
	if err != nil {
		return nil, err
	}
	defer clear(data)
	values, err := readForm(string(data), "decision", "csrf")
	decision := values.Get("decision")
	if err != nil || !isSessionToken(values.Get("csrf")) || (decision != "approve" && decision != "deny") {
		return nil, ErrInvalidSessionRequest
	}
	return values, nil
}

func readForm(data string, allowed ...string) (url.Values, error) {
	if len(data) > maxPortalInput {
		return nil, ErrInvalidSessionRequest
	}
	fields, err := url.ParseQuery(data)
	if err != nil {
		return nil, ErrInvalidSessionRequest
	}
	for name, values := range fields {
		if len(values) != 1 || !slices.Contains(allowed, name) || !utf8.ValidString(values[0]) {
			return nil, ErrInvalidSessionRequest
		}
	}
	return fields, nil
}

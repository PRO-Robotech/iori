// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

type jsonObject map[string]json.RawMessage

func (c *Client) request(ctx context.Context, method, path, token string, body []byte,
	operation Operation,
) (jsonObject, error) {
	endpoint := c.origin
	endpoint.Path = path
	if c.endpoint.AuthMode == AuthKanameJWT && (operation == OperationDataRead || operation == OperationSubkeysRead) {
		endpoint.RawQuery = "version=1"
	}
	var requestBody io.Reader
	if body != nil {
		requestBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), requestBody)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.endpoint.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.endpoint.Namespace)
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || resp.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	limit := int64(maxErrorBytes)
	if resp.StatusCode == http.StatusOK {
		limit = maxResponseBytes
		if operation == "" {
			limit = maxLoginBytes
		}
	}
	if resp.ContentLength > limit {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	reply, ok := decodeObject(raw)
	if !ok {
		return nil, ErrUnavailable
	}
	if resp.StatusCode == http.StatusOK {
		if reply["errors"] != nil {
			return nil, ErrUnavailable
		}
		if auth := reply["auth"]; c.endpoint.AuthMode == AuthKanameJWT && auth != nil && !bytes.Equal(auth, []byte("null")) {
			return nil, ErrUnavailable
		}
		return reply, nil
	}
	var messages []string
	if len(reply) == 1 && json.Unmarshal(reply["errors"], &messages) == nil && messages != nil {
		switch {
		case resp.StatusCode == http.StatusNotFound && method == http.MethodGet && len(messages) == 0:
			// Vault returns an empty errors array for a missing KV version.
			// An unsupported route and a destroyed version have different bodies.
			return nil, ErrNotFound
		case resp.StatusCode == http.StatusBadRequest && operation == OperationCASCreate &&
			len(messages) == 1 && messages[0] == "check-and-set parameter did not match the current version":
			return nil, ErrCASConflict
		}
	}
	return nil, ErrUnavailable
}

func decodeObject(raw []byte) (jsonObject, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return nil, false
	}
	object := make(jsonObject)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || object[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, false
		}
		object[key] = value
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return object, true
}

func validMetadata(raw json.RawMessage) bool {
	meta, ok := decodeObject(raw)
	if !ok {
		return false
	}
	return bytes.Equal(meta["version"], []byte("1")) &&
		bytes.Equal(meta["destroyed"], []byte("false")) &&
		bytes.Equal(meta["deletion_time"], []byte(`""`))
}

func readSubkeys(reply jsonObject) (map[string]struct{}, string, error) {
	data, ok := decodeObject(reply["data"])
	if !ok || !validMetadata(data["metadata"]) {
		return nil, "", ErrUnavailable
	}
	subkeys, ok := decodeObject(data["subkeys"])
	if !ok {
		return nil, "", ErrUnavailable
	}
	marker := ""
	keys := make(map[string]struct{}, len(subkeys))
	for key, leaf := range subkeys {
		if !bytes.Equal(leaf, []byte("null")) {
			return nil, "", ErrUnavailable
		}
		nonce, isMarker := strings.CutPrefix(key, MarkerPrefix)
		if isMarker {
			if _, err := MarkerName(nonce); marker != "" || err != nil {
				return nil, "", ErrMarkerMismatch
			}
			marker = key
			continue
		}
		if !vaultinput.ValidKey(key) {
			return nil, "", ErrUnavailable
		}
		keys[key] = struct{}{}
	}
	if marker == "" {
		return nil, "", ErrMarkerMismatch
	}
	return keys, marker, nil
}

func readValues(reply jsonObject) (map[string]string, error) {
	data, ok := decodeObject(reply["data"])
	if !ok || !validMetadata(data["metadata"]) {
		return nil, ErrUnavailable
	}
	document, ok := decodeObject(data["data"])
	if !ok {
		return nil, ErrUnavailable
	}
	markerSeen := false
	values := make(map[string]string, len(document))
	for key, rawValue := range document {
		var value *string
		if json.Unmarshal(rawValue, &value) != nil || value == nil {
			return nil, ErrUnavailable
		}
		nonce, isMarker := strings.CutPrefix(key, MarkerPrefix)
		if isMarker {
			if _, err := MarkerName(nonce); markerSeen || err != nil || *value != markerValue {
				return nil, ErrMarkerMismatch
			}
			markerSeen = true
			continue
		}
		if !vaultinput.ValidKey(key) {
			return nil, ErrUnavailable
		}
		values[key] = *value
	}
	if !markerSeen || len(values) == 0 {
		return nil, ErrMarkerMismatch
	}
	return values, nil
}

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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

type jsonObject map[string]json.RawMessage

type casBody struct {
	Options struct {
		CAS int `json:"cas"`
	} `json:"options"`
	Data map[string]string `json:"data"`
}

func (c *Client) request(ctx context.Context, route Route, token string, body []byte,
	operation Operation,
) (jsonObject, error) {
	endpoint := c.origin
	endpoint.Path = route.Path
	endpoint.RawQuery = route.RawQuery
	var requestBody io.Reader
	if body != nil {
		requestBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, route.Method, endpoint.String(), requestBody)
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
	limit := responseLimit(resp.StatusCode, operation)
	if resp.ContentLength > limit {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return decodeResponse(resp.StatusCode, route.Method, operation, c.endpoint.AuthMode == AuthKanameJWT, raw)
}

func responseLimit(statusCode int, operation Operation) int64 {
	if statusCode != http.StatusOK {
		return maxErrorBytes
	}
	if operation == "" {
		return maxLoginBytes
	}
	return maxResponseBytes
}

func decodeResponse(statusCode int, method string, operation Operation, rejectAuth bool, raw []byte) (jsonObject, error) {
	if int64(len(raw)) > responseLimit(statusCode, operation) {
		return nil, ErrUnavailable
	}
	reply, ok := decodeObject(raw)
	if !ok {
		return nil, ErrUnavailable
	}
	if statusCode == http.StatusOK {
		if reply["errors"] != nil {
			return nil, ErrUnavailable
		}
		if rejectAuth && hasAuthResponse(reply) {
			return nil, ErrUnavailable
		}
		return reply, nil
	}
	var messages []string
	if len(reply) == 1 && json.Unmarshal(reply["errors"], &messages) == nil && messages != nil {
		switch {
		case statusCode == http.StatusNotFound && method == http.MethodGet && len(messages) == 0:
			// Vault returns an empty errors array for a missing KV version.
			// An unsupported route and a destroyed version have different bodies.
			return nil, ErrNotFound
		case statusCode == http.StatusBadRequest && operation == OperationCASCreate &&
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
	return validMetadataVersion(raw, "1")
}

func validMetadataVersion(raw json.RawMessage, version string) bool {
	meta, ok := decodeObject(raw)
	if !ok {
		return false
	}
	return bytes.Equal(meta["version"], []byte(version)) &&
		bytes.Equal(meta["destroyed"], []byte("false")) &&
		bytes.Equal(meta["deletion_time"], []byte(`""`))
}

func hasAuthResponse(reply jsonObject) bool {
	auth := reply["auth"]
	return auth != nil && !bytes.Equal(auth, []byte("null"))
}

// DecodeWorkloadValues reads selected keys from a live, pinned KV v2 version.
// Provider-owned database documents can use other physical versions and have
// no Iori mutation marker. The approved launch plan supplies the version and keys.
func DecodeWorkloadValues(raw []byte, version string, keys []string) (map[string]string, error) {
	physicalVersion, err := strconv.ParseInt(version, 10, 64)
	if err != nil || physicalVersion <= 0 || strconv.FormatInt(physicalVersion, 10) != version || len(keys) == 0 {
		return nil, ErrUnavailable
	}
	reply, ok := decodeObject(raw)
	if !ok || hasAuthResponse(reply) || reply["errors"] != nil {
		return nil, ErrUnavailable
	}
	data, ok := decodeObject(reply["data"])
	if !ok || !validMetadataVersion(data["metadata"], version) {
		return nil, ErrUnavailable
	}
	document, ok := decodeObject(data["data"])
	if !ok {
		return nil, ErrUnavailable
	}
	values := make(map[string]string, len(keys))
	for _, key := range keys {
		var value *string
		encoded := document[key]
		if !vaultinput.ValidKey(key) || json.Unmarshal(encoded, &value) != nil || value == nil ||
			len(*value) > 256<<10 || strings.ContainsRune(*value, 0) {
			return nil, ErrUnavailable
		}
		if strings.ContainsRune(*value, utf8.RuneError) {
			canonical, err := jcs.Transform(encoded)
			clear(canonical)
			if err != nil {
				return nil, ErrUnavailable
			}
		}
		values[key] = *value
	}
	return values, nil
}

// DecodeOpenBaoVersionSubkeys returns the selected null-leaf field names and
// a future scheduled deletion, if present. A native 404 with the exact
// version's deletion or destruction metadata is a confirmed absence. An
// unqualified 404 cannot establish absence, even if its errors array is empty.
func DecodeOpenBaoVersionSubkeys(raw []byte, status int, version string, keys []string, observedAt time.Time) ([]string, time.Time, error) {
	var zero time.Time
	physical, err := strconv.ParseInt(version, 10, 64)
	if err != nil || physical <= 0 || strconv.FormatInt(physical, 10) != version || observedAt.IsZero() || len(keys) == 0 {
		return nil, zero, ErrUnavailable
	}
	reply, ok := decodeObject(raw)
	if !ok || hasAuthResponse(reply) || reply["errors"] != nil ||
		(reply["wrap_info"] != nil && !bytes.Equal(reply["wrap_info"], []byte("null"))) {
		return nil, zero, ErrUnavailable
	}
	var warnings []string
	if raw := reply["warnings"]; raw != nil && (json.Unmarshal(raw, &warnings) != nil || len(warnings) != 0) {
		return nil, zero, ErrUnavailable
	}
	data, ok := decodeObject(reply["data"])
	if !ok || len(data) != 2 || data["subkeys"] == nil {
		return nil, zero, ErrUnavailable
	}
	metadata, ok := decodeObject(data["metadata"])
	if !ok || !bytes.Equal(metadata["version"], []byte(version)) ||
		(!bytes.Equal(metadata["destroyed"], []byte("true")) && !bytes.Equal(metadata["destroyed"], []byte("false"))) {
		return nil, zero, ErrUnavailable
	}
	var created, deletion *string
	if json.Unmarshal(metadata["created_time"], &created) != nil || created == nil ||
		json.Unmarshal(metadata["deletion_time"], &deletion) != nil || deletion == nil {
		return nil, zero, ErrUnavailable
	}
	createdAt, err := time.Parse(time.RFC3339Nano, *created)
	if err != nil || createdAt.IsZero() {
		return nil, zero, ErrUnavailable
	}
	var deletionTime time.Time
	if *deletion != "" {
		deletionTime, err = time.Parse(time.RFC3339Nano, *deletion)
		if err != nil || deletionTime.Before(createdAt) {
			return nil, zero, ErrUnavailable
		}
	}
	missing := bytes.Equal(metadata["destroyed"], []byte("true")) ||
		(!deletionTime.IsZero() && !observedAt.Before(deletionTime))
	if status == http.StatusNotFound && missing && bytes.Equal(data["subkeys"], []byte("null")) {
		return nil, zero, nil
	}
	if status != http.StatusOK || missing {
		return nil, zero, ErrUnavailable
	}
	subkeys, ok := decodeObject(data["subkeys"])
	if !ok {
		return nil, zero, ErrUnavailable
	}
	for _, leaf := range subkeys {
		if !bytes.Equal(leaf, []byte("null")) {
			return nil, zero, ErrUnavailable
		}
	}
	fields := make([]string, 0, len(keys))
	for _, key := range keys {
		if !vaultinput.ValidKey(key) {
			return nil, zero, ErrUnavailable
		}
		if subkeys[key] != nil {
			fields = append(fields, key)
		}
	}
	return fields, deletionTime, nil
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

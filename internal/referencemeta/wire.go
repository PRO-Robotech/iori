// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"slices"
	"unicode/utf8"
)

const (
	wireVersion          = 1
	confirmed            = "confirmed"
	missingOrMismatch    = "missing_or_mismatch"
	actorUnauthenticated = "actor_unauthenticated"
	unavailable          = "unavailable"
)

type wireAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type wireActor struct {
	SubjectID string `json:"subjectId"`
	ClientID  string `json:"clientId"`
	AccountID string `json:"accountId"`
	ACRLevel  int    `json:"acrLevel"`
	ExpiresAt string `json:"expiresAt"`
}

type wireScope struct {
	InstallationID string      `json:"installationId"`
	Address        wireAddress `json:"address"`
	RPC            string      `json:"rpc"`
	Actor          wireActor   `json:"actor"`
}

type routeSelector struct {
	ComponentID  string `json:"componentId"`
	RouteID      string `json:"routeId"`
	RouteVersion string `json:"routeVersion"`
}

type databaseSelector struct {
	ComponentID string `json:"componentId"`
	Kind        string `json:"kind"`
	EnvName     string `json:"envName"`
	SourceID    string `json:"sourceId"`
	Version     string `json:"version"`
	Key         string `json:"key"`
}

type selector interface {
	routeSelector | databaseSelector
}

type wireItem[S selector] struct {
	ItemID   string `json:"itemId"`
	Selector S      `json:"selector"`
}

type wireResult[S selector] struct {
	wireItem[S]
	Result        string `json:"result"`
	HTTPS         *bool  `json:"https,omitempty"`
	WebCompatible *bool  `json:"webCompatible,omitempty"`
}

type wireRequest[S selector] struct {
	Version   int           `json:"version"`
	RequestID string        `json:"requestId"`
	Scope     wireScope     `json:"scope"`
	Items     []wireItem[S] `json:"items"`
}

type wireResponse[S selector] struct {
	Version   int             `json:"version"`
	RequestID string          `json:"requestId"`
	Scope     wireScope       `json:"scope"`
	Items     []wireResult[S] `json:"items"`
}

func makeWireItem[S selector](value S) (wireItem[S], error) {
	canonical, err := json.Marshal(value)
	if err != nil {
		return wireItem[S]{}, err
	}
	digest := sha256.Sum256(canonical)
	return wireItem[S]{ItemID: base64.RawURLEncoding.EncodeToString(digest[:]), Selector: value}, nil
}

func decodeResponse[S selector](raw []byte) (wireResponse[S], error) {
	var response wireResponse[S]
	if !utf8.Valid(raw) || exactObject(raw, &response, []string{"version", "requestId", "scope", "items"}) != nil {
		return wireResponse[S]{}, errInvalidResponse
	}
	return response, nil
}

func (a *wireAddress) UnmarshalJSON(raw []byte) error {
	type fields wireAddress
	return exactObject(raw, (*fields)(a), []string{"accountId", "projectId", "applicationId", "environmentId"})
}

func (a *wireActor) UnmarshalJSON(raw []byte) error {
	type fields wireActor
	return exactObject(raw, (*fields)(a), []string{"subjectId", "clientId", "accountId", "acrLevel", "expiresAt"})
}

func (s *wireScope) UnmarshalJSON(raw []byte) error {
	type fields wireScope
	return exactObject(raw, (*fields)(s), []string{"installationId", "address", "rpc", "actor"})
}

func (s *routeSelector) UnmarshalJSON(raw []byte) error {
	type fields routeSelector
	return exactObject(raw, (*fields)(s), []string{"componentId", "routeId", "routeVersion"})
}

func (s *databaseSelector) UnmarshalJSON(raw []byte) error {
	type fields databaseSelector
	return exactObject(raw, (*fields)(s), []string{"componentId", "kind", "envName", "sourceId", "version", "key"})
}

func (r *wireResult[S]) UnmarshalJSON(raw []byte) error {
	type fields wireResult[S]
	return exactObject(raw, (*fields)(r), []string{"itemId", "selector", "result"}, "https", "webCompatible")
}

func exactObject(raw []byte, dst any, required []string, optional ...string) error {
	reader := json.NewDecoder(bytes.NewReader(raw))
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return errInvalidResponse
	}
	seen := make(map[string]bool, len(required)+len(optional))
	remaining := len(required)
	for reader.More() {
		token, err := reader.Token()
		key, ok := token.(string)
		needed := slices.Contains(required, key)
		if err != nil || !ok || seen[key] || (!needed && !slices.Contains(optional, key)) {
			return errInvalidResponse
		}
		seen[key] = true
		if needed {
			remaining--
		}
		var value json.RawMessage
		if err := reader.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return errInvalidResponse
		}
	}
	if token, err := reader.Token(); err != nil || token != json.Delim('}') || remaining != 0 {
		return errInvalidResponse
	}
	if _, err := reader.Token(); err != io.EOF || json.Unmarshal(raw, dst) != nil {
		return errInvalidResponse
	}
	return nil
}

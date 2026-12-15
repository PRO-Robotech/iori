// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ownercontrol binds a protected owner control exchange to the
// installed scope before an operation can reach the owner.
package ownercontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	Path    = "/v2/control"
	Version = 2
)

var (
	ErrInvalid = errors.New("invalid scoped owner control message")
	ErrScope   = errors.New("owner control scope does not match the installation")
)

// Scope is the logical owner contour authorized by the installed mTLS profile.
// Its address and target are independent of the pair carried by the operation.
type Scope struct {
	InstallationID string             `json:"installationId"`
	ControllerID   string             `json:"controllerId"`
	Address        fenceproof.Address `json:"address"`
	Target         store.FenceTarget  `json:"target"`
}

// WorkloadSlotIdentity is the exact Deployment lifetime measured by a
// protected workload owner.
type WorkloadSlotIdentity struct {
	ClusterID    string `json:"clusterId"`
	Namespace    string `json:"namespace"`
	NamespaceUID string `json:"namespaceUid"`
	Name         string `json:"name"`
	UID          string `json:"uid"`
}

type envelope struct {
	Version int   `json:"version"`
	Scope   Scope `json:"scope"`
	Payload any   `json:"payload"`
}

// Wrap encloses an operation request or reply in the scoped protocol.
func Wrap(scope Scope, payload any) ([]byte, error) {
	return json.Marshal(envelope{Version: Version, Scope: scope, Payload: payload})
}

// Unwrap validates the exact envelope and its address before returning the
// original operation bytes for the owner's strict operation-specific decoder.
func Unwrap(raw []byte, expected Scope) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrInvalid
	}
	var version int
	var scope, payload json.RawMessage
	seen := make(map[string]bool, 3)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return nil, ErrInvalid
		}
		seen[name] = true
		switch name {
		case "version":
			err = decoder.Decode(&version)
		case "scope":
			err = decoder.Decode(&scope)
		case "payload":
			err = decoder.Decode(&payload)
		default:
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, ErrInvalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err := decoder.Token(); err != io.EOF || version != Version || len(scope) == 0 ||
		len(payload) == 0 || payload[0] != '{' {
		return nil, ErrInvalid
	}
	canonical, err := jcs.Transform(scope)
	var actual Scope
	if err != nil || !jwsv1.DecodeCanonical(canonical, &actual) {
		return nil, ErrInvalid
	}
	if actual != expected {
		return nil, ErrScope
	}
	return payload, nil
}

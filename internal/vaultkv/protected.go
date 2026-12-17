// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

// ProtectedOperation binds an exact request to its canonical Vault body.
// The executor may use Body until Execute returns.
type ProtectedOperation struct {
	Request GrantRequest
	Body    []byte
}

// ProtectedResponse is the authenticated authoritative Vault response after
// the protected route admits this exact operation.
type ProtectedResponse struct {
	StatusCode int
	Body       []byte
}

// ProtectedExecutor owns protected transport and verification. It returns a
// response only for a verified Vault result. Guard, receipt and transport
// failures return errors, including when the route itself returns HTTP 404.
type ProtectedExecutor interface {
	Execute(ctx context.Context, operation ProtectedOperation) (ProtectedResponse, error)
}

// NewProtected configures the OAuth mode. HTTPS trust is supplied by the executor.
func NewProtected(cfg Config, executor ProtectedExecutor) (*Client, error) {
	if err := cfg.Endpoint.Validate(); err != nil {
		return nil, err
	}
	if cfg.AuthMode != AuthProtectedOAuth || executor == nil || cfg.Timeout <= 0 {
		return nil, errors.New("protected Vault access requires OAuth mode, an executor and positive timeout")
	}
	concrete := reflect.ValueOf(executor)
	switch concrete.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		if concrete.IsNil() {
			return nil, errors.New("protected Vault access requires a concrete executor")
		}
	}
	return &Client{endpoint: cfg.Endpoint, timeout: min(cfg.Timeout, MaxOperationTime), protected: executor}, nil
}

// ValidateBody checks the exact CAS=0 document and its bound mutation marker.
// Read operations require an empty body.
func (op ProtectedOperation) ValidateBody() error {
	switch op.Request.Operation {
	case OperationSubkeysRead, OperationDataRead:
		if len(op.Body) == 0 {
			return nil
		}
	case OperationCASCreate:
		if op.validCASBody() {
			return nil
		}
	}
	return ErrInvalid
}

func (op ProtectedOperation) validCASBody() bool {
	var payload casBody
	if len(op.Body) > maxRequestBytes || json.Unmarshal(op.Body, &payload) != nil || payload.Options.CAS != 0 ||
		len(payload.Data) == 0 || len(payload.Data) > maxRequestBytes/8+1 ||
		(op.Request.Target.RetireOperationID == "") != (len(payload.Data) > 1) {
		return false
	}
	canonical, err := json.Marshal(payload)
	defer clear(canonical)
	if err != nil || !bytes.Equal(op.Body, canonical) {
		return false
	}
	markerSeen := false
	for key, value := range payload.Data {
		if nonce, marker := strings.CutPrefix(key, MarkerPrefix); marker {
			name, err := MarkerName(nonce)
			if err != nil || markerSeen || value != markerValue || markerDigest(name) != op.Request.MarkerDigest {
				return false
			}
			markerSeen = true
		} else if !vaultinput.ValidKey(key) {
			return false
		}
	}
	return markerSeen
}

func (c *Client) executeProtected(ctx context.Context, route Route, operation ProtectedOperation) (jsonObject, error) {
	if err := operation.ValidateBody(); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	reply, err := c.protected.Execute(ctx, operation)
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if err != nil {
		if err == ErrConfigACLNotApplied && operation.Request.Purpose == PurposeRead && operation.Request.Target.Kind == KindConfig {
			return nil, err
		}
		return nil, operationFailure(err)
	}
	return decodeResponse(reply.StatusCode, route.Method, operation.Request.Operation, true, reply.Body)
}

// ValidateProtectedResponse accepts only definitive results from the Vault
// origin for the dispatched operation. In particular, an unexpected auth
// response or Vault error is never copied to a protected route receipt.
func ValidateProtectedResponse(statusCode int, operation Operation, body []byte) bool {
	method := http.MethodGet
	switch operation {
	case OperationCASCreate:
		method = http.MethodPost
	case OperationDataRead, OperationSubkeysRead:
	default:
		return false
	}
	reply, err := decodeResponse(statusCode, method, operation, true, body)
	if err != nil {
		return err == ErrNotFound || err == ErrCASConflict
	}
	switch operation {
	case OperationCASCreate:
		return validMetadata(reply["data"])
	case OperationSubkeysRead:
		_, _, err := readSubkeys(reply)
		return err == nil
	default:
		_, err := readValues(reply)
		return err == nil
	}
}

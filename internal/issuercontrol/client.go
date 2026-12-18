// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package issuercontrol binds the isolated OpenBao signing owner to a single
// active deployment over a private, authenticated HTTP/2 stream.
package issuercontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	// MaxTransaction bounds the entire challenge stream. The owner makes
	// several fresh checks before and after independent Kubernetes and
	// OpenBao writes, each subject to the controller's read quota.
	MaxTransaction = 45 * time.Second
	Path           = "/v1/managed-https/issuer"
	limit          = 32 << 10
	lineLimit      = 12 << 10
	maxChecks      = 48
	ensure         = "ensure"
	retire         = "retire"
)

var errInvalid = errors.New("invalid managed HTTPS issuer exchange")

// The controller sends no URL, installed trust settings, credential or
// Kubernetes manifest. Both ends independently derive the exact same issuer.
type intent struct {
	Action  string                         `json:"action"`
	Target  kubeobserve.ManagedHTTPSTarget `json:"target"`
	Binding string                         `json:"binding"`
}

type reply struct {
	Binding   string `json:"binding"`
	Challenge string `json:"challenge,omitempty"`
	Result    string `json:"result,omitempty"`
}

func encode(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, errInvalid
	}
	canonical, err := jcs.Transform(data)
	if err != nil || len(canonical) >= lineLimit {
		return nil, errInvalid
	}
	return canonical, nil
}

func binding(action string, route *kubeobserve.ManagedHTTPSRoute) (string, error) {
	if route == nil || route.IssuerPlan().Name == "" || (action != ensure && action != retire) {
		return "", errInvalid
	}
	data, err := encode([]any{"iori-managed-https-issuer-v1", action, route.IssuerProfile(), route.IssuerPlan(), route.IssuerTarget()})
	if err != nil {
		return "", errInvalid
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func validUID(s string) bool {
	parsed, err := uuid.Parse(s)
	return err == nil && parsed != uuid.Nil && parsed.String() == s
}

// Client authorizes only while the calling assignment and readiness checks
// continue to match. A broken stream never resends an unconfirmed operation.
type Client struct{ transport *ownerhttp.Client }

func NewClient(config ownerhttp.Config) (*Client, error) {
	if config.Timeout <= 0 || config.Timeout > MaxTransaction || config.Path != "" {
		return nil, errInvalid
	}
	config.Path = Path
	config.MinTLSVersion = tls.VersionTLS13
	config.RequireHTTP2 = true
	config.RequestLimit, config.ResponseLimit = limit, limit
	transport, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport}, nil
}
func (c *Client) Ensure(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, checkCurrent func(context.Context) error) (string, error) {
	return c.exchange(ctx, route, ensure, checkCurrent)
}
func (c *Client) Retire(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, checkRetired func(context.Context) error) error {
	_, err := c.exchange(ctx, route, retire, checkRetired)
	return err
}

func (c *Client) exchange(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, action string, check func(context.Context) error) (string, error) {
	if c == nil || c.transport == nil || check == nil || ctx == nil {
		return "", errInvalid
	}
	digest, err := binding(action, route)
	if err != nil {
		return "", err
	}
	first, err := encode(intent{Action: action, Target: route.IssuerTarget(), Binding: digest})
	if err != nil {
		return "", err
	}
	if err := check(ctx); err != nil {
		return "", err
	}
	var result string
	seen := make(map[string]bool)
	err = c.transport.ExchangeLines(ctx, first, func(raw []byte) ([]byte, error) {
		var msg reply
		if !jwsv1.DecodeCanonical(raw, &msg) || msg.Binding != digest {
			return nil, errInvalid
		}
		if msg.Challenge == "" {
			if len(seen) == 0 || (action == ensure && !validUID(msg.Result)) || (action == retire && msg.Result != "retired") {
				return nil, errInvalid
			}
			result = msg.Result
			return nil, nil
		}
		if msg.Result != "" || !validUID(msg.Challenge) || seen[msg.Challenge] || len(seen) >= maxChecks {
			return nil, errInvalid
		}
		seen[msg.Challenge] = true
		if err := check(ctx); err != nil {
			return nil, err
		}
		// Echo the unpredictable, request-bound challenge on the same live
		// connection only after a fresh check of this exact desired state.
		return bytes.Clone(raw), nil
	})
	if err != nil {
		return "", err
	}
	if result == "" || ctx.Err() != nil {
		return "", ownerhttp.ErrUnavailable
	}
	if err := check(ctx); err != nil {
		return "", err
	}
	return result, nil
}

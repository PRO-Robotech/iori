// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package metricsproxy implements a single private operation. Its wire request
// contains only a Gateway proof. There is no endpoint for caller-selected
// tenants, selectors, backend headers, methods or URLs.
package metricsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	Path          = "/v1/applicationMetrics:read"
	requestLimit  = jwsv1.MaxProofBytes + 32
	responseLimit = 128 << 10
	serverBudget  = 4 * time.Second
)

type request struct {
	Proof string `json:"proof"`
}

type result struct {
	RequestID string                `json:"request_id"`
	Coverage  []appmetrics.Interval `json:"coverage"`
	Samples   []appmetrics.Sample   `json:"samples"`
}

type Client struct {
	trust     metricsgrant.Trust
	transport *ownerhttp.Client
}

func NewClient(trust metricsgrant.Trust, origin string, identity tls.Certificate, roots *x509.CertPool) (*Client, error) {
	if !trust.Valid() || len(identity.Certificate) == 0 {
		return nil, ownerhttp.ErrInvalidConfig
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil || !ownerhttp.MatchesOnlyURI(leaf, metricsgrant.APICaller) {
		return nil, ownerhttp.ErrInvalidConfig
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: origin, Path: Path, PeerURI: metricsgrant.ProxyIdentity, ClientCertificate: identity, RootCAs: roots,
		Timeout: serverBudget + time.Second, RequestLimit: requestLimit, ResponseLimit: responseLimit,
		MinTLSVersion: tls.VersionTLS13, CancelDialWithRequest: true,
	})
	if err != nil {
		return nil, err
	}
	return &Client{trust: trust, transport: client}, nil
}

func targetAddress(t metricsgrant.Target) store.Address {
	return store.Address{AccountID: t.AccountID, ProjectID: t.ProjectID, ApplicationID: t.ApplicationID, EnvironmentID: t.EnvironmentID}
}

// Read can only relay the authenticated public operation selected in apihttp.
// It never sends the user's OAuth bearer to the Proxy.
func (c *Client) Read(ctx context.Context, address store.Address, q appmetrics.Query) ([]appmetrics.Sample, error) {
	series, err := c.ReadCovered(ctx, address, q)
	return series.Samples, err
}

// ReadCovered preserves confirmed periods even when no events were observed.
func (c *Client) ReadCovered(ctx context.Context, address store.Address, q appmetrics.Query) (appmetrics.Series, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	proof, claims, ok := metricsgrant.Forward(ctx, c.trust, q, time.Now())
	if !ok || targetAddress(claims.Target) != address {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, claims.ExpiresAt())
	defer cancel()
	body, err := json.Marshal(request{Proof: proof})
	if err != nil {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	raw, err := c.transport.Post(ctx, body)
	var reply result
	if err != nil || ctx.Err() != nil || !exactJSON(raw, &reply) || reply.RequestID != claims.RequestID ||
		!validSamples(q, reply.Samples) || !time.Now().Before(claims.ExpiresAt()) {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	series := appmetrics.Series{Query: q, Samples: reply.Samples, Coverage: reply.Coverage}
	if !series.ValidCoverage() {
		return appmetrics.Series{}, appmetrics.ErrUnavailable
	}
	return series, nil
}

// Both ends use the same closed structs and encoding. Reject duplicate fields,
// aliases, extra members and null values, even on the internal mTLS exchange.
func exactJSON(raw []byte, value any) bool {
	if json.Unmarshal(raw, value) != nil {
		return false
	}
	encoded, err := json.Marshal(value)
	return err == nil && bytes.Equal(encoded, raw)
}

func validSamples(q appmetrics.Query, samples []appmetrics.Sample) bool {
	if samples == nil || int64(len(samples)) >= q.PointCount() {
		return false
	}
	previous := q.Start
	for _, sample := range samples {
		if !q.Contains(sample.Timestamp, previous) || sample.Value < 0 || math.IsInf(sample.Value, 0) || math.IsNaN(sample.Value) {
			return false
		}
		previous = sample.Timestamp
	}
	return true
}

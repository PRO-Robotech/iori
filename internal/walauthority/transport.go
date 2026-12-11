// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	verifyPath       = "/v1/wal/verify"
	maxRequestBytes  = 16 << 10
	maxResponseBytes = 16 << 10
)

func newTransport(config Config, connectionLimit int) (*ownerhttp.Client, error) {
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: config.Origin, Path: verifyPath, PeerURI: config.PeerURI,
		ClientCertificate: config.ClientCertificate, RootCAs: config.RootCAs, Timeout: config.Timeout,
		RequestLimit: maxRequestBytes, ResponseLimit: maxResponseBytes, ConnectionLimit: connectionLimit,
	})
	if err != nil {
		return nil, errInvalidConfig
	}
	return client, nil
}

func (c *Client) read(ctx context.Context, packet wireRequest) ([]byte, error) {
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, errUnavailable
	}
	transport := c.transport
	switch store.RequestClassFromContext(ctx) {
	case store.ControllerReportRequest:
		transport = c.reports
	case store.ReadinessProbeRequest:
		transport = c.probes
	}
	raw, err := transport.Post(ctx, payload)
	if errors.Is(err, ownerhttp.ErrInvalidResponse) {
		return nil, errInvalidResponse
	}
	if err != nil {
		return nil, errUnavailable
	}
	return raw, nil
}

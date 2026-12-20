// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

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
		PeerSPKISHA256:    config.PeerSPKISHA256,
		ClientCertificate: config.ClientCertificate, RootCAs: config.RootCAs, Timeout: config.Timeout,
		RequestLimit: maxRequestBytes, ResponseLimit: maxResponseBytes, ConnectionLimit: connectionLimit,
		CancelDialWithRequest: true,
	})
	if err != nil {
		return nil, errInvalidConfig
	}
	return client, nil
}

func (c *Client) read(ctx context.Context, packet wireRequest) ([]byte, int, error) {
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, 0, errUnavailable
	}
	transport := c.transport
	switch store.RequestClassFromContext(ctx) {
	case store.ControllerReportRequest:
		transport = c.reports
	case store.ReadinessProbeRequest:
		transport = c.probes
	}
	raw, status, err := transport.PostStatus(ctx, payload)
	if errors.Is(err, ownerhttp.ErrInvalidResponse) {
		return nil, status, errInvalidResponse
	}
	if err != nil || status != http.StatusOK {
		return nil, status, errUnavailable
	}
	return raw, status, nil
}

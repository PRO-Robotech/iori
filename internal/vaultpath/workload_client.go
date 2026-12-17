// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// DispatchWorkload sends one signed read to the pinned delivery listener and
// accepts values in exactly the order of the signed key list.
func (c *Client) DispatchWorkload(ctx context.Context, op workloadgrant.Request, proof string, originalJWT []byte) ([]string, error) {
	route, err := c.workloadDispatchRoute(ctx, op, proof, originalJWT)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, op.Deadline)
	defer cancel()
	request, err := c.newWorkloadDispatchRequest(ctx, route, proof, originalJWT, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	defer response.Body.Close()
	return readWorkloadDispatchReceipt(ctx, response, op)
}

func (c *Client) workloadDispatchRoute(ctx context.Context, op workloadgrant.Request, proof string, originalJWT []byte) (vaultkv.Route, error) {
	if c == nil || c.http == nil || ctx.Err() != nil || op.Endpoint != c.endpoint || !jwsv1.ValidJTI(op.AttemptID) ||
		!time.Now().Before(op.Deadline) || len(op.Keys) == 0 || len(proof) > workloadgrant.MaxProofBytes || !dispatchJWT.MatchString(proof) {
		return vaultkv.Route{}, vaultkv.ErrUnavailable
	}
	if len(originalJWT) > MaxTokenBytes || !dispatchJWT.Match(originalJWT) {
		return vaultkv.Route{}, access.ErrUnauthenticated
	}
	route, ok := workloadRoute(c.endpoint, op.Reference)
	if !ok {
		return vaultkv.Route{}, vaultkv.ErrUnavailable
	}
	return route, nil
}

func (c *Client) newWorkloadDispatchRequest(ctx context.Context, route vaultkv.Route, proof string, originalJWT []byte, body io.Reader) (*http.Request, error) {
	requestURL := c.origin
	requestURL.Path, requestURL.RawQuery = route.Path, route.RawQuery
	request, err := http.NewRequestWithContext(ctx, route.Method, requestURL.String(), body)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request.Header.Set(TokenHeader, "Bearer "+string(originalJWT))
	request.Header.Set(ProofHeader, proof)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if c.endpoint.Namespace != "" {
		request.Header.Set(NamespaceHeader, c.endpoint.Namespace)
	}
	return request, nil
}

func readWorkloadDispatchReceipt(ctx context.Context, response *http.Response, op workloadgrant.Request) ([]string, error) {
	if ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if response.StatusCode == http.StatusUnauthorized {
		return nil, access.ErrUnauthenticated
	}
	if response.StatusCode != http.StatusOK || !vaultJSON(response) || response.ContentLength > MaxResponseBytes {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	defer clear(raw)
	var receipt workloadReceipt
	if err != nil || len(raw) > MaxResponseBytes || ctx.Err() != nil ||
		!jwsv1.DecodeCanonical(raw, &receipt) || receipt.Version != WireVersion || receipt.AttemptID != op.AttemptID ||
		receipt.VaultVersion != op.Reference.Version || len(receipt.Values) != len(op.Keys) {
		clear(receipt.Values)
		return nil, vaultkv.ErrUnavailable
	}
	for _, value := range receipt.Values {
		if len(value) > 256<<10 || strings.ContainsRune(value, 0) {
			clear(receipt.Values)
			return nil, vaultkv.ErrUnavailable
		}
	}
	return receipt.Values, nil
}

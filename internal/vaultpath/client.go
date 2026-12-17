// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxDispatchProofBytes = 8 << 10

var (
	errDispatchConfig = errors.New("invalid protected Vault route configuration")
	dispatchJWT       = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// ClientConfig pins the underlying Vault endpoint and the separate guarded HTTPS route.
type ClientConfig struct {
	Endpoint          vaultkv.Endpoint
	Origin            string
	PeerURI           string
	ClientCertificate tls.Certificate
	RootCAs           *x509.CertPool
	Timeout           time.Duration
}

// Client dispatches a proof-bound operation over the pinned route.
type Client struct {
	endpoint vaultkv.Endpoint
	origin   url.URL
	http     *http.Client
	native   *http.Client
}

func (c *Client) Endpoint() vaultkv.Endpoint {
	if c == nil {
		return vaultkv.Endpoint{}
	}
	return c.endpoint
}

func NewClient(config ClientConfig) (*Client, error) {
	if config.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || config.Endpoint.Validate() != nil || config.Timeout <= 0 {
		return nil, errDispatchConfig
	}
	guardOrigin, err := ioriclient.NormalizeOrigin(config.Origin)
	vaultOrigin, vaultErr := ioriclient.NormalizeOrigin(config.Endpoint.Origin)
	if err != nil || vaultErr != nil || guardOrigin == vaultOrigin {
		return nil, errDispatchConfig
	}
	origin, err := url.Parse(guardOrigin)
	if err != nil {
		return nil, errDispatchConfig
	}
	timeout := min(config.Timeout, vaultkv.MaxOperationTime)
	transport, err := newDispatchTransport(config, origin.Hostname(), timeout)
	if err != nil {
		return nil, err
	}
	dispatch := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	native := &http.Client{
		Transport:     transport.Clone(),
		Timeout:       NativeWorkloadTimeout,
		CheckRedirect: dispatch.CheckRedirect,
	}
	return &Client{
		endpoint: config.Endpoint, origin: *origin, http: dispatch, native: native,
	}, nil
}

// Dispatch exchanges one signed operation for a receipt from the guarded route.
// The original JWT and proof are used only in this request.
func (c *Client) Dispatch(ctx context.Context, op vaultkv.ProtectedOperation, proof string, originalJWT []byte) (vaultkv.ProtectedResponse, error) {
	if c == nil || c.http == nil || ctx.Err() != nil || op.Request.Endpoint != c.endpoint ||
		!jwsv1.ValidJTI(op.Request.AttemptID) || !time.Now().Before(op.Request.Deadline) ||
		len(proof) > maxDispatchProofBytes || !dispatchJWT.MatchString(proof) {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	if len(originalJWT) > ioriclient.MaxOriginalBearerBytes || !dispatchJWT.Match(originalJWT) {
		return vaultkv.ProtectedResponse{}, access.ErrUnauthenticated
	}
	route, err := vaultkv.CanonicalRoute(op.Request)
	if err != nil || op.ValidateBody() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, op.Request.Deadline)
	defer cancel()
	requestURL := c.origin
	requestURL.Path, requestURL.RawQuery = route.Path, route.RawQuery
	var body io.Reader
	if route.Method == http.MethodPost {
		body = bytes.NewReader(op.Body)
	}
	request, err := http.NewRequestWithContext(ctx, route.Method, requestURL.String(), body)
	if err != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Authorization", "Bearer "+string(originalJWT))
	request.Header.Set("X-Iori-Vault-Proof", proof)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.endpoint.Namespace != "" {
		request.Header.Set("X-Vault-Namespace", c.endpoint.Namespace)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	defer response.Body.Close()
	return readDispatchReceipt(ctx, response, op.Request)
}

func readDispatchReceipt(ctx context.Context, response *http.Response, request vaultkv.GrantRequest) (vaultkv.ProtectedResponse, error) {
	if ctx.Err() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return vaultkv.ProtectedResponse{}, access.ErrUnauthenticated
	case http.StatusForbidden:
		denied := response.Header.Values(DeniedAttemptHeader)
		if len(denied) == 1 && denied[0] == request.AttemptID {
			return vaultkv.ProtectedResponse{}, vaultkv.ErrPermissionDenied
		}
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	case http.StatusOK:
	default:
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	media, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 ||
		(len(parameters) != 0 && (len(parameters) != 1 || !strings.EqualFold(parameters["charset"], "utf-8"))) ||
		response.ContentLength > maxDispatchReceiptBytes {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxDispatchReceiptBytes+1))
	if err != nil || len(raw) > maxDispatchReceiptBytes || ctx.Err() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	receipt, ok := decodeDispatchReceipt(raw)
	if !ok || receipt.Version != 1 || receipt.AttemptID != request.AttemptID ||
		!vaultkv.ValidateProtectedResponse(receipt.StatusCode, request.Operation, receipt.Body) || ctx.Err() != nil {
		return vaultkv.ProtectedResponse{}, vaultkv.ErrUnavailable
	}
	return vaultkv.ProtectedResponse{StatusCode: receipt.StatusCode, Body: receipt.Body}, nil
}

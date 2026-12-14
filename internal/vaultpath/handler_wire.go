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
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	TokenHeader     = "Authorization"
	ProofHeader     = "X-Iori-Vault-Proof"
	NamespaceHeader = "X-Vault-Namespace"
	// DeniedAttemptHeader carries the exact verified attempt for an IAM denial.
	DeniedAttemptHeader = "X-Iori-Vault-Denied-Attempt"
	WireVersion         = 1
	MaxTokenBytes       = 16 << 10
	MaxProofBytes       = vaultgrant.MaxProtectedProofBytes
	MaxBodyBytes        = 4 << 20

	maxVaultResponseBytes = MaxBodyBytes + (64 << 10)
	maxVaultErrorBytes    = 8 << 10
	maxRouteBytes         = 2048
	// MaxResponseBytes includes base64 and the response envelope.
	MaxResponseBytes = ((maxVaultResponseBytes + 2) / 3 * 4) + 256
)

// Response carries an authoritative KV observation from the protected route.
// Body is encoded as base64 so the client recovers the exact upstream bytes.
type Response struct {
	Version    int    `json:"version"`
	AttemptID  string `json:"attemptId"`
	StatusCode int    `json:"statusCode"`
	Body       []byte `json:"body"`
}

func (h *Handler) observeRoute(r *http.Request) (vaultkv.Route, vaultkv.Operation, int) {
	u := r.URL
	if u == nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		u.RawPath != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		len(u.Path) > maxRouteBytes || len(u.RawQuery) > len("version=1") ||
		path.Clean(u.Path) != u.Path || r.RequestURI != u.RequestURI() ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 ||
		!matchesNamespace(r.Header.Values(NamespaceHeader), h.config.Endpoint.Namespace) {
		return vaultkv.Route{}, "", http.StatusBadRequest
	}
	mount := "/v1/" + h.config.Endpoint.KVMount + "/"
	rel, ok := strings.CutPrefix(u.Path, mount)
	if !ok {
		return vaultkv.Route{}, "", http.StatusBadRequest
	}
	isData := strings.HasPrefix(rel, "data/")
	isSubkeys := strings.HasPrefix(rel, "subkeys/")
	route := vaultkv.Route{Method: r.Method, Path: u.Path, RawQuery: u.RawQuery}
	contentType := r.Header.Values("Content-Type")
	switch r.Method {
	case http.MethodGet:
		if len(contentType) != 0 {
			return vaultkv.Route{}, "", http.StatusUnsupportedMediaType
		}
		if u.RawQuery != "version=1" || (!isData && !isSubkeys) {
			return vaultkv.Route{}, "", http.StatusBadRequest
		}
		if isData {
			return route, vaultkv.OperationDataRead, 0
		}
		return route, vaultkv.OperationSubkeysRead, 0
	case http.MethodPost:
		if len(contentType) != 1 || contentType[0] != "application/json" {
			return vaultkv.Route{}, "", http.StatusUnsupportedMediaType
		}
		if u.RawQuery != "" || !isData {
			return vaultkv.Route{}, "", http.StatusBadRequest
		}
		return route, vaultkv.OperationCASCreate, 0
	default:
		return vaultkv.Route{}, "", http.StatusMethodNotAllowed
	}
}

func matchesNamespace(values []string, namespace string) bool {
	if namespace == "" {
		return len(values) == 0
	}
	return len(values) == 1 && values[0] == namespace
}

func readToken(headers http.Header) (string, bool) {
	values := headers.Values(TokenHeader)
	if len(values) != 1 || len(headers.Values("X-Vault-Token")) != 0 {
		return "", false
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok {
		return "", false
	}
	return singleCompact([]string{token}, MaxTokenBytes)
}

func singleCompact(values []string, limit int) (string, bool) {
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > limit {
		return "", false
	}
	value := values[0]
	parts := 0
	for segment := range strings.SplitSeq(value, ".") {
		if len(segment) == 0 {
			return "", false
		}
		for i := 0; i < len(segment); i++ {
			char := segment[i]
			if !('a' <= char && char <= 'z') && !('A' <= char && char <= 'Z') &&
				!('0' <= char && char <= '9') && char != '-' && char != '_' {
				return "", false
			}
		}
		parts++
	}
	return value, parts == 3
}

func readOperationBody(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	if r.Method == http.MethodGet {
		if r.ContentLength > 0 {
			return nil, http.StatusBadRequest
		}
		if r.Body != nil && r.Body != http.NoBody {
			var scratch [1]byte
			n, err := io.ReadFull(r.Body, scratch[:])
			if n != 0 || err != io.EOF || len(r.Trailer) != 0 {
				return nil, http.StatusBadRequest
			}
		}
		return nil, 0
	}
	if r.ContentLength > MaxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, http.StatusBadRequest
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		clear(raw)
		var overflow *http.MaxBytesError
		if errors.As(err, &overflow) {
			return nil, http.StatusRequestEntityTooLarge
		}
		return nil, http.StatusBadRequest
	}
	if len(raw) == 0 || len(r.Trailer) != 0 {
		clear(raw)
		return nil, http.StatusBadRequest
	}
	return raw, 0
}

func upstreamClient(timeout time.Duration, roots *x509.CertPool) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    roots.Clone(),
			},
			TLSHandshakeTimeout:    timeout,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 64 << 10,
			Protocols:              protocols,
			DisableKeepAlives:      true,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (h *Handler) forward(ctx context.Context, route vaultkv.Route, operation vaultkv.Operation,
	original, body []byte) (int, []byte, error) {
	response, err := requestVault(ctx, h.upstream, h.origin, h.config, route, original, body)
	if err != nil {
		return 0, nil, vaultkv.ErrUnavailable
	}
	defer response.Body.Close()

	if !vaultJSON(response) {
		return 0, nil, vaultkv.ErrUnavailable
	}
	var limit int64
	switch response.StatusCode {
	case http.StatusOK:
		limit = maxVaultResponseBytes
	case http.StatusNotFound, http.StatusBadRequest:
		limit = maxVaultErrorBytes
	default:
		return 0, nil, vaultkv.ErrUnavailable
	}
	if response.ContentLength > limit {
		return 0, nil, vaultkv.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || ctx.Err() != nil ||
		!vaultkv.ValidateProtectedResponse(response.StatusCode, operation, raw) {
		clear(raw)
		return 0, nil, vaultkv.ErrUnavailable
	}
	return response.StatusCode, raw, nil
}

func requestVault(ctx context.Context, client *http.Client, origin url.URL, cfg Config,
	route vaultkv.Route, original, body []byte) (*http.Response, error) {
	origin.Path, origin.RawQuery = route.Path, route.RawQuery
	request, err := http.NewRequestWithContext(ctx, route.Method, origin.String(), bytes.NewReader(body))
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if cfg.OpenBao == nil {
		request.Header.Set("X-Vault-Token", string(original))
	} else {
		cfg.OpenBao.setHeaders(request.Header, original)
	}
	if cfg.Endpoint.Namespace != "" {
		request.Header.Set(NamespaceHeader, cfg.Endpoint.Namespace)
	}
	if route.Method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	return client.Do(request)
}

func vaultJSON(response *http.Response) bool {
	contentType := response.Header.Values("Content-Type")
	if len(contentType) != 1 || len(response.Header.Values("Content-Encoding")) != 0 {
		return false
	}
	media, _, err := mime.ParseMediaType(contentType[0])
	return err == nil && media == "application/json"
}

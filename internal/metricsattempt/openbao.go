// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsattempt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	maxKVBody    = 16 << 10
	maxTokenSize = 4 << 10
)

var (
	serviceTokenForm = regexp.MustCompile(`^(hvs|s)\.[A-Za-z0-9_-]+$`)
	digestForm       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func newOpenBaoClient(load func() (*tls.Config, error), serverPin [sha256.Size]byte) (*http.Client, error) {
	transport, err := ioriclient.NewSingleExchangeTransport("")
	if err != nil {
		return nil, ErrUnavailable
	}
	transport.MaxConnsPerHost = maxConcurrent
	transport.ResponseHeaderTimeout = attemptTimeout
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
		local, err := load()
		if err != nil || local == nil || local.InsecureSkipVerify || local.RootCAs == nil || local.RootCAs.Equal(x509.NewCertPool()) ||
			len(local.Certificates) != 1 || len(local.Certificates[0].Certificate) == 0 || local.Certificates[0].PrivateKey == nil {
			return nil, ErrUnavailable
		}
		identity := local.Certificates[0]
		requested := false
		config := &tls.Config{
			RootCAs: local.RootCAs.Clone(), MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0].IsCA ||
					sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverPin {
					return ErrUnavailable
				}
				return nil
			},
			GetClientCertificate: func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := req.SupportsCertificate(&identity); err != nil {
					return nil, ErrUnavailable
				}
				requested = true
				return &identity, nil
			},
		}
		dialer := &tls.Dialer{Config: config}
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, ErrUnavailable
		}
		if !requested {
			_ = conn.Close()
			return nil, ErrUnavailable
		}
		return conn, nil
	}
	return &http.Client{
		Transport: transport, Timeout: attemptTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func readAgentToken(path string) (string, error) {
	raw, err := trustedfile.Read(path, maxTokenSize, true)
	defer clear(raw)
	if err != nil || !serviceTokenForm.Match(raw) {
		return "", ErrUnavailable
	}
	return string(raw), nil
}

func (c *Client) read(ctx context.Context, endpoint, token string) (int64, map[string]int64, error) {
	reply, err := c.exchange(ctx, http.MethodGet, endpoint, token, nil)
	if err != nil {
		return 0, nil, err
	}
	data, _ := reply["data"].(map[string]any)
	payload, _ := data["data"].(map[string]any)
	entries, ok := payload["entries"].(map[string]any)
	version := c.liveVersion(data["metadata"])
	if !ok || len(payload) != 1 || len(entries) > shardCapacity || version == 0 || (version == 1) != (len(entries) == 0) {
		return 0, nil, ErrUnavailable
	}
	result := make(map[string]int64, len(entries)+1)
	for digest, value := range entries {
		expiry := positiveInt(value)
		if !digestForm.MatchString(digest) || expiry == 0 {
			return 0, nil, ErrUnavailable
		}
		result[digest] = expiry
	}
	return version, result, nil
}

func (c *Client) write(ctx context.Context, endpoint, token string, version int64, entries map[string]int64) error {
	payload := struct {
		Options map[string]int64            `json:"options"`
		Data    map[string]map[string]int64 `json:"data"`
	}{
		Options: map[string]int64{"cas": version}, Data: map[string]map[string]int64{"entries": entries},
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > maxKVBody {
		return ErrUnavailable
	}
	reply, err := c.exchange(ctx, http.MethodPost, endpoint, token, body)
	if err != nil {
		return err
	}
	// The data CAS uses a separate version counter from metadata CAS. Bao
	// returns the custom metadata it observed in this data write, so a change
	// between the read and write may spend the ID but cannot permit dispatch.
	if c.liveVersion(reply["data"]) != version+1 {
		return ErrUnavailable
	}
	return nil
}

func (c *Client) liveVersion(value any) int64 {
	metadata, _ := value.(map[string]any)
	if metadata["deletion_time"] != "" || metadata["destroyed"] != false ||
		!MatchesShardMetadata(metadata["custom_metadata"], c.metadata) {
		return 0
	}
	version := positiveInt(metadata["version"])
	if version == math.MaxInt64 {
		return 0
	}
	return version
}

func positiveInt(value any) int64 {
	number, _ := value.(json.Number)
	integer, err := number.Int64()
	if err != nil || integer <= 0 {
		return 0
	}
	return integer
}

func (c *Client) exchange(ctx context.Context, method, endpoint, token string, payload []byte) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("X-Vault-Token", token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrPermissionDenied
	}
	if resp.StatusCode != http.StatusOK && !(resp.StatusCode == http.StatusBadRequest && method == http.MethodPost) {
		return nil, ErrUnavailable
	}
	media, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if charset := params["charset"]; err != nil || media != "application/json" || (charset != "" && !strings.EqualFold(charset, "utf-8")) ||
		len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > maxKVBody {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKVBody+1))
	if err != nil || len(raw) > maxKVBody || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	reply, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	if resp.StatusCode == http.StatusBadRequest {
		messages, _ := reply["errors"].([]any)
		if len(reply) == 1 && len(messages) == 1 && messages[0] == "check-and-set parameter did not match the current version" {
			return nil, errCASConflict
		}
		return nil, ErrUnavailable
	}
	if reply["errors"] != nil || reply["auth"] != nil || reply["wrap_info"] != nil {
		return nil, ErrUnavailable
	}
	return reply, nil
}

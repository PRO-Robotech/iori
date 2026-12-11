// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"time"
)

const maxOpenBaoBindingResponse = 64 << 10

// OpenBao's native random request IDs use UUID text without UUIDv4 bit constraints.
var openBaoRequestID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func openBaoBindingClient(cfg OpenBaoBrokerConfig) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
			TLSClientConfig:        &tls.Config{RootCAs: cfg.RootCAs, MinVersion: tls.VersionTLS13},
			TLSHandshakeTimeout:    cfg.Timeout,
			ResponseHeaderTimeout:  cfg.Timeout,
			MaxResponseHeaderBytes: 32 << 10,
			DisableCompression:     true,
			DisableKeepAlives:      true,
			Protocols:              protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (b *OpenBaoBroker) bindingRequest(ctx context.Context, claim OpenBaoBindingClaim, token string, body []byte) (*http.Request, error) {
	endpoint := b.origin
	endpoint.Path = "/v1/" + claim.Target.Binding.Reference.Path
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// The transport gets one fresh connection and has no replayable request body.
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Token", token)
	request.Header.Set(OpenBaoEffectRequestHeader, claim.Request.RequestID)
	if ns := claim.Target.Vault.Namespace; ns != "" {
		request.Header.Set("X-Vault-Namespace", ns)
	}
	return request, nil
}

func (b *OpenBaoBroker) postBinding(request *http.Request, requestID string) (OpenBaoBindingReceipt, error) {
	response, err := b.client.Do(request)
	if err != nil {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoBindingResponse {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoBindingResponse+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoBindingResponse {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	nativeID := openBaoInitialReceipt(raw)
	if nativeID == "" || request.Context().Err() != nil {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	return OpenBaoBindingReceipt{BrokerRequestID: requestID, VaultRequestID: nativeID, Version: "1"}, nil
}

func openBaoInitialReceipt(raw []byte) string {
	root := jsonObject(raw)
	id, _ := root["request_id"].(string)
	if !openBaoRequestID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		!fields(root, "request_id", "lease_id", "lease_duration", "renewable", "auth", "wrap_info", "warnings", "mount_type", "data") ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["auth"] != nil || root["wrap_info"] != nil || (root["mount_type"] != nil && root["mount_type"] != "kv") {
		return ""
	}
	if warnings := root["warnings"]; warnings != nil {
		array, ok := warnings.([]any)
		if !ok || len(array) != 0 {
			return ""
		}
	}
	data, _ := root["data"].(map[string]any)
	created, _ := data["created_time"].(string)
	timestamp, err := time.Parse(time.RFC3339Nano, created)
	if err != nil || timestamp.IsZero() || !fields(data, "created_time", "custom_metadata", "deletion_time", "destroyed", "version") ||
		data["custom_metadata"] != nil || data["deletion_time"] != "" || data["destroyed"] != false || data["version"] != json.Number("1") {
		return ""
	}
	return id
}

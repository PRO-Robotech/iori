// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	agentSocket = "/var/run/iori/bao-agent/initializer.sock"
	maxKVReply  = 64 << 10
)

// The initial writer has its own Agent and ServiceAccount. Only the writer
// mounts the private socket. Workloads receive rendered files, never a proxy.
type agentStore struct {
	client *http.Client
}

// EnsureWithAgent can access only the compiled catalog via the local
// auto-auth Agent. The installation controller owns bootstrap authorization.
func EnsureWithAgent(ctx context.Context, key Key, mode Mode) error {
	store := newAgentStore(agentSocket)
	defer store.client.CloseIdleConnections()
	return Ensure(ctx, store, key, mode)
}

func newAgentStore(socket string) agentStore {
	return agentStore{client: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
			},
			DisableCompression:     true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (a agentStore) Metadata(ctx context.Context, key Key) (Metadata, error) {
	reply, err := a.call(ctx, key, "metadata", nil)
	if err != nil {
		return Metadata{}, err
	}
	versions, _ := reply["versions"].(map[string]any)
	current, _ := versions["1"].(map[string]any)
	deleted, deletedOK := current["deletion_time"].(string)
	destroyed, destroyedOK := current["destroyed"].(bool)
	if reply["current_version"] != json.Number("1") || len(versions) != 1 || !deletedOK || !destroyedOK {
		return Metadata{}, errors.New("invalid KV version metadata")
	}
	return Metadata{CurrentVersion: initialVersion, Deleted: deleted != "", Destroyed: destroyed}, nil
}

func (a agentStore) Read(ctx context.Context, key Key) (Record, error) {
	reply, err := a.call(ctx, key, "data", nil)
	if err != nil {
		return Record{}, err
	}
	metadata, _ := reply["metadata"].(map[string]any)
	data, _ := reply["data"].(map[string]any)
	value, _ := data["value"].(string)
	if metadata["deletion_time"] != "" || metadata["destroyed"] != false || metadata["version"] != json.Number("1") ||
		len(data) != 1 || !validValue(key, []byte(value)) {
		return Record{}, errors.New("invalid platform KV data")
	}
	return Record{Version: initialVersion, Value: []byte(value)}, nil
}

func (a agentStore) Create(ctx context.Context, key Key, value []byte) error {
	if !validValue(key, value) {
		return errors.New("invalid platform KV input")
	}
	// The catalog permits only ASCII base64 or hex, neither can escape the
	// JSON string. Keep the transient payload in one clearable buffer.
	body := make([]byte, 0, len(value)+64)
	body = append(body, `{"options":{"cas":0},"data":{"value":"`...)
	body = append(body, value...)
	body = append(body, `"}}`...)
	defer clear(body)
	reply, err := a.call(ctx, key, "data", body)
	if err != nil {
		return err
	}
	if reply["version"] != json.Number("1") {
		return errors.New("unexpected KV create version")
	}
	return nil
}

// An empty, structured OpenBao not-found reply is the only absence signal.
// A deleted version includes data.metadata even on 404. Do not expose
// response bodies, request URLs or transport errors to an init container log.
func (a agentStore) call(ctx context.Context, key Key, section string, body []byte) (map[string]any, error) {
	path, ok := key.Path()
	if !ok || (section != "metadata" && section != "data") || (body != nil && section != "data") {
		return nil, errors.New("unknown platform KV destination")
	}
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/v1/"+Mount+"/"+section+"/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid Agent request")
	}
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.GetBody = nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, errors.New("platform Agent unavailable")
	}
	defer resp.Body.Close()
	kind, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || resp.Header.Get("Content-Encoding") != "" ||
		(resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound) {
		return nil, errors.New("platform KV request rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKVReply+1))
	defer clear(raw)
	if err != nil || len(raw) > maxKVReply {
		return nil, errors.New("invalid platform KV reply")
	}
	reply, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, errors.New("malformed platform KV reply")
	}
	if resp.StatusCode == http.StatusNotFound {
		messages, ok := reply["errors"].([]any)
		if method == http.MethodGet && len(reply) == 1 && ok && len(messages) == 0 {
			return nil, ErrNotFound
		}
		return nil, errors.New("unconfirmed platform KV absence")
	}
	data, ok := reply["data"].(map[string]any)
	if !ok || reply["errors"] != nil || reply["auth"] != nil {
		return nil, errors.New("invalid platform KV envelope")
	}
	return data, nil
}

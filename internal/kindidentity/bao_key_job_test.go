// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

// Model independent metadata readback and CAS0 writes. A normal reconciliation
// has no reason to request key data.
type platformKeyReconcileStore struct {
	values                   map[platformsecrets.Key][]byte
	metadata, reads, creates int
}

func (s *platformKeyReconcileStore) Metadata(_ context.Context, key platformsecrets.Key) (platformsecrets.Metadata, error) {
	s.metadata++
	if _, ok := s.values[key]; !ok {
		return platformsecrets.Metadata{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Metadata{CurrentVersion: 1}, nil
}

func (s *platformKeyReconcileStore) Read(_ context.Context, key platformsecrets.Key) (platformsecrets.Record, error) {
	s.reads++
	value, ok := s.values[key]
	if !ok {
		return platformsecrets.Record{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Record{Version: 1, Value: bytes.Clone(value)}, nil
}

func (s *platformKeyReconcileStore) Create(_ context.Context, key platformsecrets.Key, value []byte) error {
	s.creates++
	if _, ok := s.values[key]; ok {
		return errors.New("duplicate platform key creation")
	}
	s.values[key] = bytes.Clone(value)
	return nil
}

func TestPlatformKeyReconciliationFirstInstallAndReuse(t *testing.T) {
	consumers := FoundationConsumers()
	browser := consumers[0]
	browser.Keys = platformKeyTargets(browser, true)
	for _, consumer := range append(consumers, browser) {
		name := consumer.Reader.Namespace
		if slices.Contains(consumer.Keys, platformsecrets.IoriGatewayBrowserSession) {
			name += "/browser"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newPlatformKeyFixture(t, consumer)
			store := &platformKeyReconcileStore{values: make(map[platformsecrets.Key][]byte)}
			reconcile := func() error {
				return fixture.run(t.Context(), ensurePublicPlatformKey(store.Metadata, store.Create))
			}
			n := len(consumer.Keys)
			for pass, wantMetadata := range []int{3 * n, 4 * n, 5 * n} {
				if err := reconcile(); err != nil {
					t.Fatal(err)
				}
				if store.metadata != wantMetadata || store.reads != 0 || store.creates != n || fixture.patches != 1 ||
					len(store.values) != n || !fixture.state.Immutable {
					t.Fatalf("pass %d returned unexpected KV operations or key state", pass+1)
				}
			}

			// Even the last key disappearing after an otherwise healthy startup
			// probe must not turn verification back into initialization.
			delete(store.values, consumer.Keys[n-1])
			if err := reconcile(); err == nil || store.creates != n || fixture.patches != 1 || len(store.values) != n-1 {
				t.Fatal("loss after bootstrap must fail without replacing any key or republishing state")
			}
		})
	}
}

func TestGatewayBrowserSessionKeyCASAndMetadata(t *testing.T) {
	const key = platformsecrets.IoriGatewayBrowserSession
	const metadata = "GET /v1/platform-secrets/metadata/prt-iori/gateway-browser-session/v1"
	const create = "POST /v1/platform-secrets/data/prt-iori/gateway-browser-session/v1"
	var calls []string
	var present bool
	client := &http.Client{Transport: kvConfigTransport(func(r *http.Request) (*http.Response, error) {
		call := r.Method + " " + r.URL.Path
		calls = append(calls, call)
		status := http.StatusOK
		var body string
		switch call {
		case metadata:
			if present {
				body = `{"data":{"current_version":1,"versions":{"1":{"destroyed":false,"deletion_time":""}}}}`
			} else {
				status, body = http.StatusNotFound, `{"errors":[]}`
			}
		case create:
			var payload struct {
				Options map[string]int    `json:"options"`
				Data    map[string]string `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatal("invalid browser session key create request")
			}
			cas, set := payload.Options["cas"]
			decoded, err := base64.StdEncoding.Strict().DecodeString(payload.Data["value"])
			defer clear(decoded)
			if present || !set || cas != 0 || len(payload.Options) != 1 || len(payload.Data) != 1 || err != nil || len(decoded) != 32 {
				t.Fatal("expected a single CAS-zero create with a 32-byte encoded session key")
			}
			present = true
			body = `{"data":{"version":1}}`
		default:
			t.Fatalf("unexpected browser session key request %s", call)
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	store := platformsecrets.NewHTTPStore(client, "https://openbao.invalid", "dummy-token")
	ensure := ensurePublicPlatformKey(store.Metadata, store.Create)
	for _, mode := range []platformsecrets.Mode{platformsecrets.ModeBootstrap, platformsecrets.ModeVerify} {
		if err := ensure(t.Context(), key, mode); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{metadata, create, metadata, metadata}; !slices.Equal(calls, want) {
		t.Fatalf("unexpected browser session key operations %v", calls)
	}
}

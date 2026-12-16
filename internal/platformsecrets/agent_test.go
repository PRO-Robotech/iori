// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func localAgent(t *testing.T, handler http.HandlerFunc) agentStore {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "agent.sock")
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	store := newAgentStore(socket)
	t.Cleanup(store.client.CloseIdleConnections)
	return store
}

func TestAgentCreateAndReuse(t *testing.T) {
	const path = "/v1/platform-secrets/"
	const suffix = "/prt-iori/cli-session/v1"
	var mu sync.Mutex
	var stored string
	var writes int
	store := localAgent(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Host != "localhost" || r.URL.RawQuery != "" || r.Header.Get("X-Vault-Request") != "true" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("unexpected destination or credential")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + path + "metadata" + suffix:
			if stored != "" {
				fmt.Fprint(w, `{"data":{"current_version":1,"versions":{"1":{"destroyed":false,"deletion_time":""}}}}`)
				return
			}
		case "GET " + path + "data" + suffix:
			if stored != "" {
				fmt.Fprintf(w, `{"data":{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":{"value":%q}}}`, stored)
				return
			}
		case "POST " + path + "data" + suffix:
			var p struct {
				Options map[string]int    `json:"options"`
				Data    map[string]string `json:"data"`
			}
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if d.Decode(&p) != nil || len(p.Options) != 1 || len(p.Data) != 1 || !validValue(IoriCLISession, []byte(p.Data["value"])) {
				t.Error("invalid KV create envelope")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if cas, ok := p.Options["cas"]; !ok || cas != 0 || stored != "" {
				t.Error("replaced key or missing CAS")
				w.WriteHeader(http.StatusConflict)
				return
			}
			writes++
			stored = p.Data["value"]
			// The server has committed but the writer cannot see the receipt.
			w.WriteHeader(http.StatusBadGateway)
			return
		default:
			t.Error("unexpected KV endpoint")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"errors":[]}`)
	})
	for _, mode := range []Mode{ModeBootstrap, ModeBootstrap, ModeVerify} {
		if err := Ensure(t.Context(), store, IoriCLISession, mode); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if writes != 1 || stored == "" {
		t.Fatal("expected one durable key")
	}
}

func TestAgentRequiresConfirmedAbsence(t *testing.T) {
	for _, tc := range []struct {
		label string
		code  int
		body  string
	}{
		{"tombstone", 404, `{"data":{"metadata":{"version":1,"destroyed":true}},"errors":[]}`},
		{"route", 404, `{"errors":["private-diagnostic"]}`},
		{"opaque", 404, `{}`},
		{"duplicate", 404, `{"errors":["private-diagnostic"],"errors":[]}`},
		{"noncanonical", 404, `{"Errors":[]}`},
		{"trailing", 404, `{"errors":[]}{}`},
		{"denied", 403, `{"errors":["private-diagnostic"]}`},
		{"redirect", 307, `{"errors":[]}`},
		{"missing version", 200, `{"data":{"current_version":1,"versions":{}}}`},
		{"conflicting destruction flags", 200, `{"data":{"current_version":1,"versions":{"1":{"destroyed":true,"destroyed":false,"deletion_time":""}}}}`},
		{"auth response", 200, `{"auth":{},"data":{"current_version":1,"versions":{"1":{"destroyed":false,"deletion_time":""}}}}`},
		{"no destruction flag", 200, `{"data":{"current_version":1,"versions":{"1":{"deletion_time":""}}}}`},
		{"malformed", 200, `{"data":"private-diagnostic"}`},
		{"size", 200, strings.Repeat("x", maxKVReply+1)},
	} {
		t.Run(tc.label, func(t *testing.T) {
			store := localAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/metadata/") {
					t.Error("advanced beyond unconfirmed metadata")
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.code == 307 {
					w.Header().Set("Location", "http://localhost/other")
				}
				w.WriteHeader(tc.code)
				fmt.Fprint(w, tc.body)
			})
			err := Ensure(t.Context(), store, IoriCLISession, ModeBootstrap)
			if err == nil || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "private-diagnostic") {
				t.Fatal("unsafe Agent error")
			}
		})
	}
}

func TestAgentRejectsDeletedOrMixedKeyRecord(t *testing.T) {
	text := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	for _, doc := range []string{
		`{"metadata":{"version":1,"destroyed":true,"deletion_time":""},"data":{"value":"` + text + `"}}`,
		`{"metadata":{"version":1,"destroyed":false,"deletion_time":"2026-12-16T00:00:00Z"},"data":{"value":"` + text + `"}}`,
		`{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":{"value":"` + text + `","other":"no"}}`,
	} {
		store := localAgent(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":`+doc+`}`)
		})
		if _, err := store.Read(context.Background(), IoriCLISession); err == nil || strings.Contains(err.Error(), text) {
			t.Fatal("accepted or disclosed malformed KV data")
		}
	}
}

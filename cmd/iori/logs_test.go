// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const (
	logEnvironment = "ien-0123456789abcdefg"
	logEnvPath     = "/iori/v1/environments/" + logEnvironment + "/"
)

func TestLogsCommandsUseProfileAndScopedRoutes(t *testing.T) {
	type request struct {
		path  string
		query url.Values
	}
	requests := make(chan request, 8)
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
			t.Error("logs require an ordinary GET without Vault credentials")
		}
		query := r.URL.Query()
		requests <- request{path: r.URL.Path, query: query}
		start, _ := strconv.ParseInt(query.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(query.Get("end"), 10, 64)
		limit, _ := strconv.Atoi(query.Get("limit"))
		event := map[string]any{"timestamp": time.Unix(start, 0).UTC(), "internal": "private-metadata"}
		if r.URL.Path == logEnvPath+"ingressLogs" {
			event["method"] = "GET"
			event["status"] = 200
			event["durationMs"] = 15
			event["bytesReceived"] = 16
			event["bytesSent"] = 32
		} else {
			event["podName"] = "example-worker"
			event["container"] = "processor"
			event["stream"] = "stderr"
			event["message"] = "first line\n\x1b[31msecond line"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"start": start, "end": end, "limit": limit, "events": []any{event}, "internal": "private-metadata",
		})
	}))

	for _, tc := range []struct {
		name     string
		route    string
		database string
	}{
		{"ingress", "ingressLogs", ""},
		{"build", "buildLogs", ""},
		{"app", "applicationLogs", ""},
		{"db", "databaseLogs", "orders-db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IORI_PROFILE", "missing-default-profile")
			args := []string{"logs", tc.name, "--env", logEnvironment, "--start", "1700000000",
				"--end", "1700000120", "--limit", "2", "--profile", "fixture", "--output", "json"}
			want := url.Values{"start": {"1700000000"}, "end": {"1700000120"}, "limit": {"2"}}
			if tc.database != "" {
				args = append(args, "--database", tc.database)
				want.Set("database", tc.database)
			}
			var out, diagnostics bytes.Buffer
			if code := run(t.Context(), args, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("logs exited %d, diagnostics %s", code, &diagnostics)
			}
			if len(requests) == 0 {
				t.Fatal("successful command sent no request")
			}
			got := <-requests
			if got.path != logEnvPath+tc.route || !reflect.DeepEqual(got.query, want) {
				t.Fatalf("wrong route or query: %s %v", got.path, got.query)
			}
			if out.String() != strings.TrimSpace(out.String())+"\n" || strings.Contains(out.String(), "private-metadata") ||
				bytes.Contains(out.Bytes(), []byte{0x1b}) {
				t.Fatalf("unexpected unprojected or unescaped output: %q", out.String())
			}
			var page struct {
				Start  int64
				End    int64
				Limit  int
				Events []map[string]any
			}
			if json.Unmarshal(out.Bytes(), &page) != nil || page.Start != 1700000000 || page.End != 1700000120 ||
				page.Limit != 2 || len(page.Events) != 1 {
				t.Fatalf("unexpected log page: %s", &out)
			}
			event := page.Events[0]
			if tc.name == "ingress" {
				if event["method"] != "GET" || event["status"] != float64(200) || event["durationMs"] != float64(15) ||
					event["bytesReceived"] != float64(16) || event["bytesSent"] != float64(32) || len(event) != 6 {
					t.Fatalf("unexpected ingress event: %v", event)
				}
			} else if event["podName"] != "example-worker" || event["container"] != "processor" ||
				event["stream"] != "stderr" || event["message"] != "first line\n\x1b[31msecond line" || len(event) != 5 {
				t.Fatalf("unexpected workload event: %v", event)
			}
		})
	}

	for _, tc := range []struct {
		name string
		args []string
		span int64
	}{
		{"default", nil, 300},
		{"since", []string{"--since", "15m"}, 900},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"logs", "build", "--env", logEnvironment}, tc.args...)
			now := time.Now().Unix()
			var out, diagnostics bytes.Buffer
			if code := run(t.Context(), args, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
				t.Fatalf("logs exited %d, diagnostics %s", code, &diagnostics)
			}
			if len(requests) == 0 {
				t.Fatal("successful command sent no request")
			}
			got := <-requests
			start, _ := strconv.ParseInt(got.query.Get("start"), 10, 64)
			end, _ := strconv.ParseInt(got.query.Get("end"), 10, 64)
			if got.path != logEnvPath+"buildLogs" || len(got.query) != 3 || got.query.Get("limit") != "100" ||
				end-start != tc.span || end < now || end > time.Now().Unix() {
				t.Fatalf("unexpected relative window: %v", got)
			}
		})
	}
}

func TestLogsRejectInvalidArgumentsBeforeNetwork(t *testing.T) {
	var requests atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing env", []string{"app"}},
		{"invalid env", []string{"build", "--env", "private-path/query"}},
		{"missing database", []string{"db", "--env", logEnvironment}},
		{"invalid database", []string{"db", "--env", logEnvironment, "--database", "orders&limit=1"}},
		{"database on ingress", []string{"ingress", "--env", logEnvironment, "--database", "orders"}},
		{"database on build", []string{"build", "--env", logEnvironment, "--database", "orders"}},
		{"database on app", []string{"app", "--env", logEnvironment, "--database", "orders"}},
		{"zero since", []string{"app", "--env", logEnvironment, "--since", "0s"}},
		{"long since", []string{"app", "--env", logEnvironment, "--since", "15m1s"}},
		{"missing end", []string{"build", "--env", logEnvironment, "--start", "1700000000"}},
		{"empty bounds", []string{"build", "--env", logEnvironment, "--start=", "--end="}},
		{"noncanonical start", []string{"app", "--env", logEnvironment, "--start", "01700000000", "--end", "1700000120"}},
		{"reverse time", []string{"app", "--env", logEnvironment, "--start", "1700000120", "--end", "1700000000"}},
		{"wide interval", []string{"build", "--env", logEnvironment, "--start", "1700000000", "--end", "1700000901"}},
		{"mixed window", []string{"db", "--env", logEnvironment, "--database", "orders", "--since", "5m",
			"--start", "1700000000", "--end", "1700000120"}},
		{"zero limit", []string{"app", "--env", logEnvironment, "--limit", "0"}},
		{"excess limit", []string{"ingress", "--env", logEnvironment, "--limit", "101"}},
		{"follow", []string{"app", "--env", logEnvironment, "--follow"}},
		{"non-JSON output", []string{"build", "--env", logEnvironment, "--output", "text"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			if code := run(t.Context(), append([]string{"logs"}, tc.args...), &out, &diagnostics); code != 2 ||
				out.Len() != 0 || diagnostics.Len() == 0 || requests.Load() != 0 {
				t.Fatalf("invalid command reached a request or wrong exit: %d, %q, %q", code, &out, &diagnostics)
			}
			if strings.Contains(diagnostics.String(), "private-path/query") || strings.Contains(diagnostics.String(), "orders&limit=1") {
				t.Fatal("invalid raw argument leaked to diagnostics")
			}
		})
	}
}

func TestLogsDoNotEchoUntrustedErrors(t *testing.T) {
	const rawCredential = "raw-credential-in-response"
	const requestID = "12345678-1234-4321-8123-123456789abc"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", requestID)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit == 1 {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"code":7,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":%q,"reason":"FORBIDDEN_ACTION","metadata":{"nextAction":%q}}]}`,
				rawCredential, apierror.Domain, rawCredential)
			return
		}
		event := map[string]any{
			"timestamp": time.Unix(1700000000, 0).UTC(), "podName": "example-worker",
			"container": "processor", "stream": "stdout", "message": rawCredential,
		}
		switch limit {
		case 2:
			event["timestamp"] = rawCredential
		case 3:
			event["podName"] = ""
		case 4:
			event["container"] = rawCredential + "/untrusted"
		case 5:
			event["stream"] = rawCredential
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"start": 1700000000, "end": 1700000120, "limit": limit, "events": []any{event},
		})
	}))
	for _, tc := range []struct {
		limit string
		code  int
	}{{"1", 4}, {"2", 1}, {"3", 1}, {"4", 1}, {"5", 1}} {
		var out, diagnostics bytes.Buffer
		args := []string{"logs", "app", "--env", logEnvironment, "--start", "1700000000", "--end", "1700000120", "--limit", tc.limit}
		if code := run(t.Context(), args, &out, &diagnostics); code != tc.code || out.Len() != 0 ||
			!strings.Contains(diagnostics.String(), requestID) || strings.Contains(diagnostics.String(), rawCredential) {
			t.Fatalf("unsafe or incorrect error: exit %d, output %q, diagnostics %q", code, &out, &diagnostics)
		}
	}
}

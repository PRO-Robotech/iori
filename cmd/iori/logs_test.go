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
			environment := logEnvironment
			if tc.database != "" {
				environment = "env/" + environment
			}
			args := []string{"logs", tc.name, "--env", environment, "--start", "1700000000",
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
		{"database source ID", []string{"db", "--env", logEnvironment, "--database", dbCatalogSource}},
		{"malformed database reference", []string{"db", "--env", "env/" + logEnvironment, "--database", "database/orders"}},
		{"ambiguous database selection", []string{"db", "--env", logEnvironment, "--database", "orders", "--database", "database/" + dbCatalogSource}},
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
		{"short missing env", []string{"env/"}},
		{"short invalid env", []string{"env/private-path/query"}},
		{"short explicit env", []string{"env/" + logEnvironment, "--env", logEnvironment}},
		{"short invalid source", []string{"env/" + logEnvironment, "--source", "private-path/query"}},
		{"short missing database", []string{"env/" + logEnvironment, "--source", "db"}},
		{"short invalid database", []string{"env/" + logEnvironment, "--source", "db", "--database", "orders&limit=1"}},
		{"short database on app", []string{"env/" + logEnvironment, "--database="}},
		{"short database on ingress", []string{"env/" + logEnvironment, "--source", "ingress", "--database", "orders"}},
		{"follow with fixed bounds", []string{"env/" + logEnvironment, "--follow", "--start", "1700000000", "--end", "1700000001"}},
		{"follow with JSON", []string{"env/" + logEnvironment, "-f", "-o", "json"}},
		{"short tail", []string{"env/" + logEnvironment, "--tail=5"}},
		{"short query", []string{"env/" + logEnvironment, "--query=*"}},
		{"short invalid format", []string{"env/" + logEnvironment, "-o", "yaml"}},
		{"separate missing env", []string{"env"}},
		{"separate missing env before flag", []string{"env", "--source", "build"}},
		{"separate invalid env", []string{"env", "private-path/query"}},
		{"separate repeated env", []string{"env", logEnvironment, "--env", logEnvironment}},
		{"separate extra positional", []string{"env", logEnvironment, "private-path/query"}},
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
	for _, selection := range [][]string{{"app", "--env", logEnvironment}, {"env/" + logEnvironment}} {
		for _, tc := range []struct {
			limit string
			code  int
		}{{"1", 4}, {"2", 1}, {"3", 1}, {"4", 1}, {"5", 1}} {
			var out, diagnostics bytes.Buffer
			args := append([]string{"logs"}, selection...)
			args = append(args, "--start", "1700000000", "--end", "1700000120", "--limit", tc.limit)
			if code := run(t.Context(), args, &out, &diagnostics); code != tc.code || out.Len() != 0 ||
				!strings.Contains(diagnostics.String(), requestID) || strings.Contains(diagnostics.String(), rawCredential) {
				t.Fatalf("unsafe or incorrect error: exit %d, output %q, diagnostics %q", code, &out, &diagnostics)
			}
		}
	}
}

func TestLogsShortFormOutputAndProtocol(t *testing.T) {
	const message = "готово\n\r\t\a\x00\x1b[31m\u007f\u009b2J\u2028\u202e!"
	const renderedMessage = `"готово\n\r\t\a\x00\x1b[31m\x7f\u009b2J\u2028\u202e!"`
	const timestamp = "2023-11-14T22:13:20.123Z"
	const workloadLine = timestamp + ` pod="example\r-worker" container="processor" stream="stderr" ` + renderedMessage + "\n"
	const ingressLine = timestamp + ` method="GET\x1b[2J" status=201 duration=15ms received=16B sent=32B` + "\n"
	for _, tc := range []struct {
		name     string
		route    string
		args     []string
		database string
		wantText string
	}{
		{"default", "applicationLogs", nil, "", workloadLine},
		{"app", "applicationLogs", []string{"--source", "app"}, "", workloadLine},
		{"build", "buildLogs", []string{"--source", "build", "--output", "text"}, "", workloadLine},
		{"ingress", "ingressLogs", []string{"--source=ingress"}, "", ingressLine},
		{"db", "databaseLogs", []string{"--database", "orders", "--source", "db"}, "orders", workloadLine},
		{"json", "applicationLogs", []string{"-o", "json"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				wantQuery := url.Values{"start": {"1700000000"}, "end": {"1700000001"}, "limit": {"2"}}
				if tc.database != "" {
					wantQuery.Set("database", tc.database)
				}
				if r.Method != http.MethodGet || r.URL.Path != logEnvPath+tc.route || !reflect.DeepEqual(r.URL.Query(), wantQuery) ||
					r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
					t.Errorf("unexpected logs request: %s %s", r.Method, r.URL)
				}
				event := map[string]any{"timestamp": "2023-11-15T00:13:20.123+02:00", "internal": "private-metadata"}
				if tc.route == "ingressLogs" {
					event["method"], event["status"], event["durationMs"] = "GET\x1b[2J", 201, 15
					event["bytesReceived"], event["bytesSent"] = 16, 32
				} else {
					event["podName"], event["container"], event["stream"] = "example\r-worker", "processor", "stderr"
					event["message"] = message
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"start": 1700000000, "end": 1700000001, "limit": 2, "events": []any{event},
				})
			}))
			for _, selection := range [][]string{{"env/" + logEnvironment}, {"env", logEnvironment}} {
				var out, diagnostics bytes.Buffer
				args := append([]string{"logs"}, selection...)
				args = append(args, "--start", "1700000000", "--end", "1700000001", "--limit", "2")
				if code := run(t.Context(), append(args, tc.args...), &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
					t.Fatalf("%v exited %d, stdout %q, stderr %q", selection, code, &out, &diagnostics)
				}
				if tc.wantText != "" {
					if out.String() != tc.wantText {
						t.Fatalf("%v text output = %q, want %q", selection, &out, tc.wantText)
					}
					continue
				}
				var page struct {
					Start  int64
					End    int64
					Limit  int
					Events []map[string]any
				}
				if json.Unmarshal(out.Bytes(), &page) != nil || page.Start != 1700000000 || page.End != 1700000001 ||
					page.Limit != 2 || len(page.Events) != 1 || len(page.Events[0]) != 5 || page.Events[0]["message"] != message {
					t.Fatalf("%v unexpected JSON output: %q", selection, &out)
				}
			}
			if requests.Load() != 2 {
				t.Fatalf("both short forms must make one request each, got %d", requests.Load())
			}
		})
	}
}

func TestLogsEmptyResponses(t *testing.T) {
	const emptyPage = `{"start":1700000000,"end":1700000001,"limit":100,"events":[]}` + "\n"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, emptyPage)
	}))
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"workload", []string{"env/" + logEnvironment}, "No log events in the requested window.\n"},
		{"ingress", []string{"env/" + logEnvironment, "--source", "ingress"}, "No log events in the requested window.\n"},
		{"separate", []string{"env", logEnvironment}, "No log events in the requested window.\n"},
		{"short JSON", []string{"env/" + logEnvironment, "--output=json"}, emptyPage},
		{"legacy JSON", []string{"app", "--env", logEnvironment}, emptyPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			args := append([]string{"logs"}, tc.args...)
			args = append(args, "--start", "1700000000", "--end", "1700000001")
			if code := run(t.Context(), args, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 || out.String() != tc.want {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diagnostics)
			}
		})
	}
}

func TestLogsEventLimitNotice(t *testing.T) {
	const workloadPage = `{"start":1700000000,"end":1700000001,"limit":1,"events":[{"timestamp":"2023-11-14T22:13:20Z","podName":"worker","container":"processor","stream":"stdout","message":"ready"}]}` + "\n"
	const ingressPage = `{"start":1700000000,"end":1700000001,"limit":1,"events":[{"timestamp":"2023-11-14T22:13:20Z","method":"GET","status":200,"durationMs":1,"bytesReceived":0,"bytesSent":1}]}` + "\n"
	const workloadText = "2023-11-14T22:13:20Z pod=\"worker\" container=\"processor\" stream=\"stdout\" \"ready\"\n"
	const ingressText = "2023-11-14T22:13:20Z method=\"GET\" status=200 duration=1ms received=0B sent=1B\n"
	const notice = "Log event limit reached (1). Narrow the window with a shorter --since or a smaller interval between --start and --end.\n"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == logEnvPath+"ingressLogs" {
			fmt.Fprint(w, ingressPage)
			return
		}
		fmt.Fprint(w, workloadPage)
	}))
	for _, tc := range []struct {
		name string
		args []string
		out  string
		hint string
	}{
		{"text workload", []string{"env", logEnvironment}, workloadText, notice},
		{"text ingress", []string{"env/" + logEnvironment, "--source", "ingress"}, ingressText, notice},
		{"JSON environment", []string{"env", logEnvironment, "-o", "json"}, workloadPage, ""},
		{"legacy JSON", []string{"ingress", "--env", logEnvironment}, ingressPage, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			args := append([]string{"logs"}, tc.args...)
			args = append(args, "--start", "1700000000", "--end", "1700000001", "--limit", "1")
			if code := run(t.Context(), args, &out, &diagnostics); code != 0 || out.String() != tc.out || diagnostics.String() != tc.hint {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diagnostics)
			}
		})
	}
}

func TestLogsHelp(t *testing.T) {
	for _, tc := range []struct {
		line string
		want string
	}{
		{"help logs", "logs build --env ID -o json"},
		{"logs -h", "logs env/ID [--source app|ingress|build|db]"},
		{"logs --help", "logs env/ID -f --since 30s"},
		{"help logs env", "logs env/ID --source ingress --limit 20"},
		{"logs env --help", "logs env/ID --source ingress --limit 20"},
		{"logs env -h", "logs env/ID --source ingress --limit 20"},
		{"logs env " + logEnvironment + " --help", "logs env ID --source db --database orders -o json"},
		{"logs env/private-environment --help", "logs env/ID [--source app|ingress|build|db]"},
		{"help logs db", "logs env/ID --source db --database orders --since 2m"},
		{"logs db --help", "logs db --env ID --database orders -o json"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			code := run(t.Context(), strings.Fields(tc.line), &out, &diagnostics)
			if code != 0 || diagnostics.Len() != 0 || !strings.Contains(out.String(), "iori "+tc.want) ||
				!strings.Contains(out.String(), "iori logs env ID [--source app|ingress|build|db]") ||
				!strings.Contains(out.String(), "REQUEST ID from iori get databases") ||
				!strings.Contains(out.String(), "--database database/SOURCE_ID") ||
				!strings.Contains(out.String(), "--profile NAME") || strings.Contains(out.String(), "private-environment") ||
				strings.Contains(out.String(), logEnvironment) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, &diagnostics)
			}
		})
	}
}

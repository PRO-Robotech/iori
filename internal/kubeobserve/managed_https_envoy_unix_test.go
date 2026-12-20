// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A CEL filter accepted by Gateway can still prevent Envoy listener activation.
// Run the plan's exact filter and JSON format on a private Unix socket.
func TestManagedHTTPSAccessLogWithNativeEnvoy(t *testing.T) {
	binary := os.Getenv("IORI_TEST_ENVOY_1_40_2")
	if binary == "" {
		t.Skip("set IORI_TEST_ENVOY_1_40_2 to the pinned Envoy binary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	version, err := exec.CommandContext(ctx, binary, "--version").CombinedOutput()
	if err != nil || !bytes.Contains(version, []byte("/1.40.2/")) {
		t.Fatalf("unexpected Envoy version: %v: %s", err, version)
	}
	profile, target := managedHTTPSFixtureInputs()
	plan, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := accessLogTestManifest(t, plan, "EnvoyProxy")
	type object = map[string]any
	telemetry := proxy["spec"].(object)["telemetry"].(object)
	settings := telemetry["accessLog"].(object)["settings"].([]any)[0].(object)
	expression := settings["matches"].([]any)[0].(string)
	format := settings["format"].(object)["json"]
	dir := t.TempDir()
	socket, logFile := filepath.Join(dir, "http.sock"), filepath.Join(dir, "access.json")
	first, last := strings.Repeat("01", 32), strings.Repeat("ef", 32)
	var routes []any
	for i, binding := range []string{first, first[:63], first + "a", strings.ToUpper(last), first[:63] + "g", "", first, first, last} {
		resource := object{"kind": "HTTPRoute", "namespace": target.Address.AccountID, "name": plan.name, "annotations": object{managedHTTPSAccessLogBindingKey: binding}}
		if i == 6 {
			resource["namespace"] = "foreign"
		}
		resources := []any{resource}
		if i == 7 {
			resources = append(resources, resource)
		}
		routes = append(routes, object{
			"match": object{"path": fmt.Sprintf("/%d", i)}, "direct_response": object{"status": 200},
			"metadata": object{"filter_metadata": object{"envoy-gateway": object{"resources": resources}}},
		})
	}
	logSink := object{
		"name": "envoy.access_loggers.file",
		"filter": object{"extension_filter": object{
			"name":         "envoy.access_loggers.extension_filters.cel",
			"typed_config": object{"@type": "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter", "expression": expression},
		}},
		"typed_config": object{"@type": "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog",
			"path": logFile, "log_format": object{"json_format": format}},
	}
	hcm := object{
		"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
		"stat_prefix": "acceptance", "access_log": []any{logSink},
		"route_config": object{"name": "test", "virtual_hosts": []any{object{"name": "test", "domains": []string{"*"}, "routes": routes}}},
		"http_filters": []any{object{"name": "envoy.filters.http.router", "typed_config": object{"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}},
	}
	listener := object{
		"name": "test", "address": object{"pipe": object{"path": socket}},
		"filter_chains": []any{object{"filters": []any{object{"name": "envoy.filters.network.http_connection_manager", "typed_config": hcm}}}},
	}
	cfg, err := json.Marshal(object{"static_resources": object{"listeners": []any{listener}}})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "--config-yaml", string(cfg), "--disable-hot-restart", "--concurrency", "1", "--log-level", "error", "--file-flush-interval-msec", "10")
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait(); close(exited) }()
	defer func() {
		cancel()
		<-exited
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	defer client.CloseIdleConnections()
	started := time.Now()
	for i := range routes {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://route.test/%d?hidden=redacted", i), nil)
		if err != nil {
			t.Fatal(err)
		}
		for {
			resp, err := client.Do(req)
			if err == nil {
				_, readErr := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if readErr != nil || resp.StatusCode != 200 {
					t.Fatalf("route %d: status %d, read error %v", i, resp.StatusCode, readErr)
				}
				break
			}
			if i != 0 {
				t.Fatal(err)
			}
			select {
			case err := <-exited:
				t.Fatalf("Envoy did not activate the listener: %v", err)
			case <-ctx.Done():
				t.Fatalf("no listener: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	for {
		data, err := os.ReadFile(logFile)
		if err == nil && bytes.Contains(data, []byte(last)) && bytes.HasSuffix(data, []byte("\n")) {
			rows := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
			if len(rows) != 2 || bytes.Contains(data, []byte("hidden")) {
				t.Fatalf("unexpected access records: %s", data)
			}
			for i, want := range []string{first, last} {
				var record object
				if err := json.Unmarshal(rows[i], &record); err != nil || record["route_binding"] != want || record["schema"] != managedHTTPSAccessLogSchema ||
					record["route_namespace"] != target.Address.AccountID || record["route_name"] != plan.name || record["route_kind"] != "HTTPRoute" ||
					record["method"] != "GET" || fmt.Sprint(record["route_resource_count"]) != "1" || fmt.Sprint(record["status"]) != "200" {
					t.Fatalf("unexpected structured log %d: %s", i, rows[i])
				}
				raw, _ := record["request_start"].(string)
				ns, parseErr := strconv.ParseInt(strings.Replace(raw, ".", "", 1), 10, 64)
				if parseErr != nil || len(raw) != 20 || raw[10] != '.' || ns < started.UnixNano() || ns > time.Now().UnixNano() {
					t.Fatalf("Envoy request time not in the live request window: %q", raw)
				}
			}
			return
		}
		select {
		case err := <-exited:
			t.Fatalf("Envoy exited before flush: %v", err)
		case <-ctx.Done():
			t.Fatalf("access log was not flushed: %v: %s", err, data)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestTopBothSeriesOnOneEnvironmentAndTimeGrid(t *testing.T) {
	end := time.Now().Unix() - 10
	start := end - 120
	var count atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		q := r.URL.Query()
		want := contract.RequestRate
		samples := []contract.Sample{{Timestamp: start, Value: 2.5}, {Timestamp: end, Value: 3.75}}
		if n%2 == 0 {
			want = contract.HTTP5xxRate
			samples = []contract.Sample{{Timestamp: start + 60, Value: 0}, {Timestamp: end, Value: 0.25}}
		}
		if r.Method != "GET" || r.URL.Path != logEnvPath+"metrics" || len(q) != 4 || q.Get("metric") != want ||
			q.Get("start") != strconv.FormatInt(start, 10) || q.Get("end") != strconv.FormatInt(end, 10) || q.Get("step") != "60" ||
			r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
			t.Error("metrics query changed its scope, signal, credential or interval")
		}
		_ = json.NewEncoder(w).Encode(contract.Series{Query: contract.Query{Metric: want, Start: start, End: end, Step: 60}, Samples: samples})
	}))
	for i, format := range []string{"table", "wide", "json"} {
		var out, diagnostics bytes.Buffer
		args := []string{"top", "--start", fmt.Sprint(start), "env/" + logEnvironment, "--end", fmt.Sprint(end), "--profile", "fixture"}
		if format != "table" {
			args = append(args, "-o", format)
		}
		if code := run(t.Context(), args, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 || count.Load() != int32(2*(i+1)) {
			t.Fatalf("%s exit %d %s %s", format, code, &out, &diagnostics)
		}
		switch format {
		case "table":
			if !strings.Contains(out.String(), "request-rate") || !strings.Contains(out.String(), "http-5xx-rate") || !strings.Contains(out.String(), "3.75") || !strings.Contains(out.String(), "0.25") {
				t.Fatalf("missing latest rates: %s", &out)
			}
		case "wide":
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != 4 {
				t.Fatalf("want three observation times: %s", &out)
			}
			for j, pair := range []string{"2.5 -", "- 0", "3.75 0.25"} {
				want := logEnvironment + " " + time.Unix(start+int64(j)*60, 0).UTC().Format(time.RFC3339) + " " + pair
				if strings.Join(strings.Fields(lines[j+1]), " ") != want {
					t.Fatalf("lost alignment: %s", &out)
				}
			}
		case "json":
			var result environmentMetrics
			if json.Unmarshal(out.Bytes(), &result) != nil || result.EnvironmentID != logEnvironment || len(result.Series) != 2 ||
				result.Series[0].Start != start || result.Series[1].End != end || len(result.Series[1].Samples) != 2 || result.Series[1].Samples[0].Value != 0 {
				t.Fatalf("invalid JSON metrics: %s", &out)
			}
		}
	}
}

func TestTopNoPartialOutputOnRevokedOrMalformedSecondRead(t *testing.T) {
	var count atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		w.Header().Set("X-Request-Id", "12345678-1234-4321-8123-123456789abc")
		if n == 2 {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"code":7,"message":"private-details","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":%q,"reason":"FORBIDDEN_ACTION"}]}`, apierror.Domain)
			return
		}
		if n == 4 {
			fmt.Fprint(w, `{"bad":"private-details"}`)
			return
		}
		q := r.URL.Query()
		fmt.Fprintf(w, `{"metric":%q,"start":%s,"end":%s,"step":%s,"samples":[{"timestamp":%s,"value":42}]}`, q.Get("metric"), q.Get("start"), q.Get("end"), q.Get("step"), q.Get("end"))
	}))
	for _, want := range []int{4, 1} {
		var out, diag bytes.Buffer
		code := run(t.Context(), []string{"top", "environment", logEnvironment, "--since", "30s", "-o", "json"}, &out, &diag)
		if code != want || out.Len() != 0 || strings.Contains(diag.String(), "private-details") || !strings.Contains(diag.String(), "12345678-1234-4321-8123-123456789abc") {
			t.Fatalf("exit %d output %q error %q", code, &out, &diag)
		}
	}
}

func TestTopEmptySeriesAndMissingObservation(t *testing.T) {
	m := environmentMetrics{EnvironmentID: logEnvironment, Series: []contract.Series{
		{Query: contract.Query{Metric: contract.RequestRate}, Samples: []contract.Sample{}},
		{Query: contract.Query{Metric: contract.HTTP5xxRate}, Samples: []contract.Sample{}},
	}}
	var out bytes.Buffer
	if err := writeEnvironmentMetrics(&out, "table", m); err != nil || !strings.Contains(out.String(), "No HTTP samples") {
		t.Fatalf("empty series: %v %s", err, &out)
	}
	out.Reset()
	m.Series[0].Samples = []contract.Sample{{Timestamp: 100, Value: 0}}
	if err := writeEnvironmentMetrics(&out, "table", m); err != nil || !strings.Contains(strings.Join(strings.Fields(out.String()), " "), "http-5xx-rate - - 0") {
		t.Fatalf("missing observations: %v %s", err, &out)
	}
}

func TestTopReportsCoverageGapsAndPreservesMeasuredZero(t *testing.T) {
	q := contract.Query{Metric: contract.RequestRate, Start: 100, End: 227, Step: 30}
	errQuery := q
	errQuery.Metric = contract.HTTP5xxRate
	complete := []contract.Interval{{Start: 100, End: 220}}
	partial := []contract.Interval{{Start: 130, End: 160}, {Start: 190, End: 220}}
	result := environmentMetrics{EnvironmentID: logEnvironment, Series: []contract.Series{
		{Query: q, Coverage: partial, Samples: []contract.Sample{{Timestamp: 160, Value: 0}}},
		{Query: errQuery, Coverage: complete, Samples: []contract.Sample{}},
	}}
	for _, format := range []string{"table", "wide"} {
		var out bytes.Buffer
		if err := writeEnvironmentMetrics(&out, format, result); err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(out.String()), " ")
		want := []string{"[1970-01-01T00:01:40Z, 1970-01-01T00:02:10Z)", "[1970-01-01T00:02:40Z, 1970-01-01T00:03:10Z)",
			"request-rate Unconfirmed intervals", "1970-01-01T00:02:40Z"}
		if format == "wide" {
			want = append(want, "1970-01-01T00:02:40Z 0 -")
		} else {
			want = append(want, "request-rate 0 1970-01-01T00:02:40Z 1")
		}
		for _, token := range want {
			if !strings.Contains(text, token) {
				t.Fatalf("%s missing %q: %s", format, token, &out)
			}
		}
		if strings.Contains(text, "http-5xx-rate Unconfirmed") || strings.Contains(text, "1970-01-01T00:03:47Z") {
			t.Fatalf("%s marked a fully covered grid or incomplete trailing interval as a gap: %s", format, &out)
		}
	}
	var out bytes.Buffer
	if err := writeEnvironmentMetrics(&out, "json", result); err != nil {
		t.Fatal(err)
	}
	var exported environmentMetrics
	if err := json.Unmarshal(out.Bytes(), &exported); err != nil || len(exported.Series) != 2 ||
		!slices.Equal(exported.Series[0].Coverage, partial) || !slices.Equal(exported.Series[1].Coverage, complete) {
		t.Fatalf("lost JSON coverage: %s %v", &out, err)
	}
	result.Series[0].Samples = []contract.Sample{}
	for _, tc := range []struct {
		coverage []contract.Interval
		note     string
	}{
		{partial, "request-rate  Unconfirmed intervals"},
		{nil, "request-rate  Coverage unknown"},
		{complete, ""},
	} {
		out.Reset()
		result.Series[0].Coverage = tc.coverage
		if err := writeEnvironmentMetrics(&out, "table", result); err != nil || !strings.Contains(out.String(), "No HTTP samples") ||
			tc.note != "" && !strings.Contains(out.String(), tc.note) || tc.note == "" && strings.Count(out.String(), "\n") != 1 {
			t.Fatalf("empty series did not distinguish its coverage: %v\n%s", err, &out)
		}
	}
}

func TestTopSyntaxAndHelp(t *testing.T) {
	t.Setenv("IORI_PROFILE", "fixture")
	for _, tc := range []struct {
		args         string
		step, window int64
	}{
		{"env " + logEnvironment, 60, 900}, {"env/" + logEnvironment + " --since 30s", 30, 30}, {"--step 1m env/" + logEnvironment + " --since 24h", 60, 86400},
	} {
		cmd, err := parseCommand(append([]string{"top"}, strings.Fields(tc.args)...))
		if err != nil || cmd.envID != logEnvironment || cmd.metrics.Step != tc.step || cmd.metrics.End-cmd.metrics.Start != tc.window {
			t.Fatalf("%s: %v %v", tc.args, cmd.metrics, err)
		}
	}
	for _, tail := range []string{"--since 1s", "--since 25h", "--since 5m --since 1m", "--start 123", "--since 1m --end 333 --start 100", "--since 24h --step 15s", "--step 1.5s", "--step 0s", "--start 100 --end 300", "--step 2h", "--step 1m --since 30s", "--metric any", "-o name", "extra"} {
		args := append([]string{"top", "env", logEnvironment}, strings.Fields(tail)...)
		if _, err := parseCommand(args); err == nil {
			t.Errorf("accepted %q", tail)
		}
	}
	for _, arg := range []string{"app/" + logEnvironment, "env/Bad", "env/ien-short", "env/" + logEnvironment + "/foreign", "env", ""} {
		if _, err := parseCommand([]string{"top", arg}); err == nil {
			t.Errorf("accepted %q", arg)
		}
	}
	for _, mode := range []helpMode{localHelp, consoleHelp} {
		var out, diag bytes.Buffer
		if code := runStandardCommand(t.Context(), []string{"top", "env", "--help"}, mode, &out, &diag); code != 0 || !strings.Contains(out.String(), "top env ENV_ID") || !strings.Contains(out.String(), "5xx") || strings.Contains(out.String(), "iori top") != (mode == localHelp) {
			t.Fatalf("help %d %s %s", code, &out, &diag)
		}
	}
}

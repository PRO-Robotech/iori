// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestTopDatabaseReadsExactCatalogEntryAndOneBoundedQuery(t *testing.T) {
	catalog, err := protojson.Marshal(databaseOrderCatalogFixture())
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Unix() - 1
	start := end - 900
	bounds := fmt.Sprintf(" --start %d --end %d", start, end)
	for _, tc := range []struct {
		name, args, want string
		exit, reads      int
	}{
		{"latest", "database primary", "Size (bytes)", 0, 1},
		{"history", "database/" + dbCatalogSource + " -o wide", time.UnixMilli(1000*start + 321).UTC().Format(time.RFC3339Nano), 0, 1},
		{"json", "db primary -o json", `"value":0`, 0, 1},
		{"no samples", "database primary", "No PostgreSQL samples", 0, 1},
		{"stale", "database primary", "older database revision", 1, 1},
		{"wrong source", "database primary", "invalid Iori database metrics response", 1, 1},
		{"missing", "database missing", "database order not found", 5, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var catalogs, queries atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodGet || r.ContentLength != 0 || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				path := "/iori/v1/environments/" + dbCatalogEnv
				if r.URL.RequestURI() == path {
					catalogs.Add(1)
					_, _ = w.Write(catalog)
					return
				}
				queries.Add(1)
				if r.URL.RequestURI() != fmt.Sprintf("%s/databaseRequests/primary/metrics?end=%d&start=%d", path, end, start) {
					t.Errorf("unexpected metrics query %s", r.URL.RequestURI())
				}
				view := contract.PublicResponse{EnvironmentID: dbCatalogEnv, RequestID: "primary", SourceID: dbCatalogSource, Revision: 12,
					PublicWindow: contract.PublicWindow{Start: start, End: end}}
				for _, m := range contract.Metrics() {
					view.Series = append(view.Series, contract.Series{Metric: m, Samples: []contract.Sample{}})
				}
				if tc.name != "no samples" {
					view.Series[0].Samples = []contract.Sample{{TimestampMillis: start*1000 + 321, Value: 9999}, {TimestampMillis: end * 1000, Value: 1048576}}
					view.Series[1].Samples = []contract.Sample{{TimestampMillis: end * 1000, Value: 0}}
				}
				if tc.name == "stale" {
					view.Revision--
				}
				if tc.name == "wrong source" {
					view.SourceID = dbCatalogOther
				}
				_ = json.NewEncoder(w).Encode(view)
			}))
			var out, diag bytes.Buffer
			code := run(t.Context(), strings.Fields("top "+tc.args+dbCatalogEnvFlag+bounds), &out, &diag)
			if code != tc.exit || queries.Load() != int32(tc.reads) || catalogs.Load() != 1 ||
				!strings.Contains(out.String()+diag.String(), tc.want) || strings.Contains(out.String()+diag.String(), "private") ||
				tc.exit != 0 && out.Len() != 0 || tc.exit == 0 && diag.Len() != 0 {
				t.Fatalf("exit=%d catalog=%d queries=%d stdout=%q stderr=%q", code, catalogs.Load(), queries.Load(), out.String(), diag.String())
			}
			if tc.name == "latest" && (strings.Contains(out.String(), "9999") || !strings.Contains(out.String(), "1048576") || !strings.Contains(out.String(), "Deadlocks (total)") || !strings.Contains(out.String(), " - ")) {
				t.Fatalf("unexpected latest output %s", out.String())
			}
			if tc.name == "json" {
				var response contract.PublicResponse
				if json.Unmarshal(out.Bytes(), &response) != nil || response.SourceID != dbCatalogSource || len(response.Series) != 7 || len(response.Series[6].Samples) != 0 {
					t.Fatal(out.String())
				}
			}
		})
	}
}

func TestTopDatabaseFlagsAndHelp(t *testing.T) {
	cmd, err := parseCommand(strings.Fields("top --env env/prod database primary"))
	if err != nil || cmd.envID != "prod" || cmd.resourceID != "primary" || cmd.databaseWindow.End-cmd.databaseWindow.Start != 900 {
		t.Fatalf("%+v: %v", cmd, err)
	}
	for _, args := range []string{
		"top database primary", "top database/primary --env env/prod", "top env/prod --env env/prod",
		"top database primary --env env/prod --env env/dev", "top database primary --env env/prod --step 1m",
		"top database primary --env env/prod --resources", "top database primary --env env/prod --start 123",
		"top db primary --env env/prod --since 25h", "top db primary --env env/prod --start 1 --end " + strconv.FormatInt(time.Now().Unix(), 10),
		"top db primary --env env/prod --since 5m --start 1 --end 2", "top db primary --env env/prod -o name",
	} {
		if _, err := parseCommand(strings.Fields(args)); err == nil {
			t.Errorf("accepted %s", args)
		}
	}
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"top", "database", "--help"}, &out, &diag); code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), "database/SOURCE_ID") || !strings.Contains(out.String(), "Counters can reset") {
		t.Fatalf("help exit %d: %s %s", code, &out, &diag)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

func TestReadDatabaseMetricsValidatesCatalogWindowAndStrictSamples(t *testing.T) {
	source := "db-" + strings.Repeat("a", 64)
	end := time.Now().Unix() - 5
	window := contract.PublicWindow{Start: end - 300, End: end}
	valid := contract.PublicResponse{EnvironmentID: testEnv, RequestID: "primary", SourceID: source, Revision: 7, PublicWindow: window}
	for _, metric := range contract.Metrics() {
		valid.Series = append(valid.Series, contract.Series{Metric: metric, Samples: []contract.Sample{}})
	}
	valid.Series[0].Samples = []contract.Sample{{TimestampMillis: window.Start*1000 + 123, Value: 0}}
	raw, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(from, to string) string {
		if !strings.Contains(string(raw), from) {
			t.Fatal(from)
		}
		return strings.Replace(string(raw), from, to, 1)
	}
	for name, body := range map[string]string{
		"valid":              string(raw),
		"wrong environment":  mutate(testEnv, "ien-0123456789abcdefh"),
		"wrong request":      mutate("primary", "other"),
		"wrong source":       mutate(source, "db-"+strings.Repeat("b", 64)),
		"wrong bounds":       mutate(fmt.Sprintf(`"end":%d`, end), fmt.Sprintf(`"end":%d`, end-1)),
		"missing revision":   mutate(`"revision":"7",`, ""),
		"duplicate series":   mutate(contract.DatabaseSizeBytes, contract.BlocksRead),
		"unrecognized field": mutate(`"value":0`, `"value":0,"podUid":"private"`),
		"case alias":         mutate(`"value":0`, `"Value":0`),
		"duplicate key":      mutate(`"value":0`, `"value":42,"value":0`),
		"missing zero":       mutate(`,"value":0`, ""),
		"null zero":          mutate(`"value":0`, `"value":null`),
		"negative":           mutate(`"value":0`, `"value":-1`),
		"null samples":       mutate(`"samples":[]`, `"samples":null`),
		"earlier sample":     mutate(strconv.FormatInt(window.Start*1000+123, 10), strconv.FormatInt(window.Start*1000-1, 10)),
		"trailing data":      string(raw) + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				want := fmt.Sprintf("%s/databaseRequests/primary/metrics?end=%d&start=%d", envPath, end, end-300)
				if r.Method != http.MethodGet || r.URL.RequestURI() != want {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.RequestURI())
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, body)
			})
			got, _, err := client.ReadDatabaseMetrics(t.Context(), testEnv, "primary", source, window)
			if name == "valid" {
				if err != nil || got.SourceID != source || len(got.Series) != 7 || got.Series[0].Samples[0].Value != 0 {
					t.Fatalf("metrics=%+v error=%v", got, err)
				}
			} else if err == nil || ExitCode(err) != 1 || got.SourceID != "" || got.Series != nil || strings.Contains(err.Error(), "private") {
				t.Fatalf("invalid response %+v error=%v", got, err)
			}
		})
	}
}

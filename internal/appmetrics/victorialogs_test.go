// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

func victoriaQuery(metric string) Query {
	start := (time.Now().Unix()/30-5)*30 + 7
	return Query{Metric: metric, Start: start, End: start + 97, Step: 30}
}

func TestVictoriaLogsFormUsesOnlyExactIngressScopeAndCompleteBuckets(t *testing.T) {
	query := victoriaQuery(HTTP5xxRate)
	end := query.Start + 90
	form := victoriaLogsForm("iori-kind", address, query, end, nil)
	want := fmt.Sprintf(`_time:[%s, %s) {source="envoy_access",cluster_id="iori-kind",account_id=%q,project_id=%q,application_id=%q,environment_id=%q} | stats count() as iori_requests, count() if (status:~"^5[0-9]{2}$") as iori_http_5xx`,
		time.Unix(query.Start, 0).UTC().Format(time.RFC3339), time.Unix(end, 0).UTC().Format(time.RFC3339),
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID)
	if form.Get("query") != want || form.Get("start") != fmt.Sprint(query.Start) || form.Get("end") != fmt.Sprint(end) ||
		form.Get("step") != "30s" || form.Get("offset") != "-7s" || form.Get("allow_partial_response") != "false" {
		t.Fatalf("unexpected scope or window: %v", form)
	}
	query.Metric = RequestRate
	if expression := victoriaLogsForm("iori-kind", address, query, end, nil).Get("query"); !strings.HasSuffix(expression, "| stats count() as iori_requests") {
		t.Fatalf("request rate must count all statuses: %q", expression)
	}
}

func statsMatrix(series ...string) []byte {
	return []byte(`{"status":"success","data":{"resultType":"matrix","result":[` + strings.Join(series, ",") + `]}}`)
}

func statsSeries(name, values string) string {
	return fmt.Sprintf(`{"metric":{"__name__":%q},"values":[%s]}`, name, values)
}

func statsPair(timestamp int64, value string) string {
	return fmt.Sprintf(`[%d,%q]`, timestamp, value)
}

func TestVictoriaLogsReportsRatesAndDistinguishesAnEmptyBucketFromZeroErrors(t *testing.T) {
	query := victoriaQuery(HTTP5xxRate)
	end := query.Start + 90
	requests := statsSeries(requestCount, statsPair(query.Start, "3")+","+statsPair(query.Start+60, "1"))
	failures := statsSeries(serverErrorCount, statsPair(query.Start, "1")+","+statsPair(query.Start+60, "0"))
	for _, test := range []struct {
		metric string
		raw    []byte
		want   []Sample
	}{
		{RequestRate, statsMatrix(requests), []Sample{{Timestamp: query.Start + 30, Value: 0.1}, {Timestamp: end, Value: 1.0 / 30}}},
		{HTTP5xxRate, statsMatrix(failures, requests), []Sample{{Timestamp: query.Start + 30, Value: 1.0 / 30}, {Timestamp: end, Value: 0}}},
		{HTTP5xxRate, statsMatrix(), []Sample{}},
		{RequestRate, statsMatrix(statsSeries(requestCount, statsPair(query.Start, "0"))), []Sample{}},
	} {
		query.Metric = test.metric
		got, err := projectVictoriaLogs(test.raw, query, end)
		if err != nil || got == nil || !slices.Equal(got, test.want) {
			t.Fatalf("%s rates %v, want %v, error %v", test.metric, got, test.want, err)
		}
	}
}

func TestVictoriaLogsRejectsUnconfirmedOrInconsistentBuckets(t *testing.T) {
	query := victoriaQuery(HTTP5xxRate)
	end := query.Start + 90
	requests := statsSeries(requestCount, statsPair(query.Start, "3"))
	failures := statsSeries(serverErrorCount, statsPair(query.Start, "1"))
	for name, raw := range map[string][]byte{
		"labels":           []byte(strings.Replace(string(statsMatrix(requests, failures)), `"__name__"`, `"account_id"`, 1)),
		"partial":          []byte(strings.Replace(string(statsMatrix(requests, failures)), `"status"`, `"isPartial":true,"status"`, 1)),
		"missing requests": statsMatrix(failures), "missing errors": statsMatrix(requests),
		"duplicate count": statsMatrix(requests, requests), "different grid positions": statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start+30, "0"))),
		"outside range":         statsMatrix(requests, statsSeries(serverErrorCount, statsPair(end, "1"))),
		"before range":          statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start-30, "1"))),
		"off grid":              statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start+1, "1"))),
		"over-count":            statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start, "4"))),
		"decimal count":         statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start, "0.1"))),
		"negative count":        statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start, "-1"))),
		"non-finite":            statsMatrix(requests, statsSeries(serverErrorCount, statsPair(query.Start, "NaN"))),
		"unrepresentable count": statsMatrix(statsSeries(requestCount, statsPair(query.Start, "9007199254740992")), failures),
	} {
		t.Run(name, func(t *testing.T) {
			if samples, err := projectVictoriaLogs(raw, query, end); samples != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("accepted incomplete or unsafe result: %v, %v", samples, err)
			}
		})
	}
}

func TestVictoriaLogsRequiresConfiguredEndpointAndAuthorizedTenant(t *testing.T) {
	_, credentials := metricsPeer(t, func(http.ResponseWriter, *http.Request) {
		t.Error("tenant and address validation must not contact the backend")
	})
	load := func() (*tls.Config, error) { return &tls.Config{RootCAs: credentials.RootCAs}, nil }
	for _, test := range []struct {
		name   string
		tenant registry.Tenant
		found  bool
		err    error
		want   error
	}{
		{name: "no tenant returns no data"},
		{name: "resolver unavailable", err: errors.New("resolver internal error"), want: ErrUnavailable},
		{name: "zero tenant cannot fall back to default", found: true, want: ErrUnavailable},
		{name: "incomplete numeric tenant", found: true, tenant: registry.Tenant{AccountID: 7}, want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			var resolves int
			resolver := func(_ context.Context, got store.Address) (registry.Tenant, bool, error) {
				resolves++
				if got != address {
					t.Fatalf("resolver received a modified address: %+v", got)
				}
				return test.tenant, test.found, test.err
			}
			if _, err := NewVictoriaLogs(observabilityhttp.VictoriaLogsURL, "iori-kind", load, resolver); err == nil {
				t.Fatal("raw query endpoint was accepted for stats")
			}
			client, err := NewVictoriaLogs(observabilityhttp.VictoriaStatsURL, "iori-kind", load, resolver)
			if err != nil {
				t.Fatal(err)
			}
			invalid := address
			invalid.ProjectID = ""
			if got, err := client.Read(t.Context(), invalid, victoriaQuery(RequestRate)); got != nil || err != ErrUnavailable || resolves != 0 {
				t.Fatalf("invalid scope reached tenant resolution: %v %v", got, err)
			}
			got, err := client.Read(t.Context(), address, victoriaQuery(RequestRate))
			if len(got) != 0 || (got == nil) != (test.want != nil) || err != test.want || resolves != 1 {
				t.Fatalf("samples=%v, resolver calls=%d, error=%v, want %v", got, resolves, err, test.want)
			}
		})
	}
	if _, err := NewVictoriaLogs(observabilityhttp.VictoriaStatsURL, "iori-kind", load, nil); err == nil {
		t.Fatal("no tenant resolver")
	}
}

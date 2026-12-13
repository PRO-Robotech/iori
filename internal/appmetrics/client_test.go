// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

var address = store.Address{
	AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
	ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
}

func testQuery() Query {
	now := time.Now().Unix()
	return Query{Metric: RequestRate, Start: now - 300, End: now, Step: 30}
}

func metricsPeer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *tls.Config) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "metrics-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	clientCA := x509.NewCertPool()
	clientCA.AddCert(parsed)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA}
	server.StartTLS()
	t.Cleanup(server.Close)
	credentials := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		RootCAs:      x509.NewCertPool(),
	}
	credentials.RootCAs.AddCert(server.Certificate())
	return server, credentials
}

func TestReadSendsOnlyFixedMTLSQueryAndCanonicalFourLabelScope(t *testing.T) {
	query := testQuery()
	query.Metric = HTTP5xxRate
	query.End = query.End - query.End%query.Step - query.Step + 1
	query.Start = query.End - 3600
	requests := make(chan url.Values, 1)
	peer, credentials := metricsPeer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/prometheus/api/v1/query_range" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" ||
			len(r.TLS.VerifiedChains) != 1 {
			t.Errorf("unexpected outbound metrics request: %s %s", r.Method, r.URL)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		requests <- r.PostForm
		timestamp := query.Start
		if r.PostForm.Get("nocache") != "1" {
			// VictoriaMetrics aligns long cached range queries to epoch-based steps.
			timestamp -= timestamp % query.Step
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[%d,"1.25"]]}]}}`, timestamp)
	})
	client, err := New(peer.URL+"/prometheus/api/v1/query_range", credentials)
	if err != nil {
		t.Fatal(err)
	}
	samples, err := client.Read(context.Background(), address, query)
	if err != nil || len(samples) != 1 || samples[0] != (Sample{Timestamp: query.Start, Value: 1.25}) {
		t.Fatalf("unexpected aggregate: %+v, %v", samples, err)
	}
	seen := <-requests
	if len(seen) != 5 || seen.Get("query") != `sum(rate(iori_gateway_http_requests_total{account_id="acc-00000000000000001",project_id="prj-00000000000000002",application_id="iap-00000000000000003",environment_id="ien-00000000000000004",status_class="5xx"}[5m]))` ||
		seen.Get("start") != fmt.Sprint(query.Start) || seen.Get("end") != fmt.Sprint(query.End) || seen.Get("step") != "30" ||
		seen.Get("nocache") != "1" {
		t.Fatalf("unexpected bounded server-generated query: %v", seen)
	}
	base, ok := expression(testQuery(), address)
	if !ok || strings.Contains(base, "status_class") {
		t.Fatalf("request rate should aggregate all HTTP statuses: %q", base)
	}
}

func TestScopeRequiresEachIndependentDimension(t *testing.T) {
	for _, dimension := range []string{"account", "project", "application", "environment"} {
		t.Run(dimension, func(t *testing.T) {
			incomplete := address
			missing := map[string]*string{
				"account": &incomplete.AccountID, "project": &incomplete.ProjectID,
				"application": &incomplete.ApplicationID, "environment": &incomplete.EnvironmentID,
			}
			*missing[dimension] = ""
			if _, ok := expression(testQuery(), incomplete); ok {
				t.Fatalf("missing %s generated a query", dimension)
			}
		})
	}
}

func TestReadRejectsUntrustedBackendResults(t *testing.T) {
	query := testQuery()
	type Case struct {
		body         string
		status       int
		location     string
		expectedNone bool
	}
	for name, test := range map[string]Case{
		"private labels":  {body: `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"cluster_id":"sensitive"},"values":[]}]}}`},
		"partial":         {body: `{"status":"success","isPartial":true,"data":{"resultType":"matrix","result":[]}}`},
		"null results":    {body: `{"status":"success","data":{"resultType":"matrix","result":null}}`},
		"upstream error":  {body: `{"status":"error","error":"private backend details"}`, status: http.StatusBadRequest},
		"wrong timestamp": {body: fmt.Sprintf(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[%d,"1"]]}]}}`, query.Start+1)},
		"nonfinite":       {body: fmt.Sprintf(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[%d,"NaN"]]}]}}`, query.Start)},
		"oversize":        {body: strings.Repeat("0", maxReply+1)},
		"redirect":        {status: http.StatusFound, location: "https://127.0.0.1:1/forbidden"},
		"no data":         {body: `{"status":"success","data":{"resultType":"matrix","result":[]}}`, expectedNone: true},
	} {
		t.Run(name, func(t *testing.T) {
			peer, credentials := metricsPeer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if test.location != "" {
					w.Header().Set("Location", test.location)
				}
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				fmt.Fprint(w, test.body)
			})
			client, err := New(peer.URL+queryPath, credentials)
			if err != nil {
				t.Fatal(err)
			}
			samples, err := client.Read(context.Background(), address, query)
			if test.expectedNone {
				if err != nil || samples == nil || len(samples) != 0 {
					t.Fatalf("an empty success must remain an empty series, got %v %v", samples, err)
				}
			} else if !errors.Is(err, ErrUnavailable) || samples != nil || err.Error() != "application metrics backend unavailable" {
				t.Fatalf("unexpected backend failure: %v %v", samples, err)
			}
		})
	}
}

func TestApplicationMetricsQueryBudgets(t *testing.T) {
	now := time.Now()
	good := Query{Metric: RequestRate, Start: now.Unix() - 86400, End: now.Unix(), Step: 60}
	if !good.Valid(now) {
		t.Fatal("the documented 24 hour query at 60 seconds must be allowed")
	}
	for name, change := range map[string]func(*Query){
		"over 1441 points": func(q *Query) { q.Step = 59 },
		"wider window":     func(q *Query) { q.Start-- },
		"future":           func(q *Query) { q.Start++; q.End++ },
		"oldest":           func(q *Query) { q.Start -= maxLookbackSeconds; q.End -= maxLookbackSeconds },
		"reverse":          func(q *Query) { q.Start, q.End = q.End, q.Start },
		"zero step":        func(q *Query) { q.Step = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			query := good
			change(&query)
			if query.Valid(now) {
				t.Fatalf("accepted query beyond the declared budget: %+v", query)
			}
		})
	}
}

func TestApplicationMetricsRequiresFixedHTTPSAndClientCredentials(t *testing.T) {
	peer, credentials := metricsPeer(t, func(http.ResponseWriter, *http.Request) {
		t.Error("validation must not contact a backend")
	})
	for _, endpoint := range []string{
		"http://victoria.internal/api/v1/query_range",
		peer.URL + "/api/v1/query_range?tenant=external",
		peer.URL + "/api/v1/query_range#",
		peer.URL + "/api/v1/../v1/query_range",
		peer.URL + "/api/v1/query",
		peer.URL + ":bad/api/v1/query_range",
	} {
		if _, err := New(endpoint, credentials); err == nil {
			t.Errorf("accepted unpinned endpoint %q", endpoint)
		}
	}
	if _, err := New(peer.URL+queryPath, &tls.Config{RootCAs: credentials.RootCAs}); err == nil {
		t.Fatal("accepted a metrics reader without its private client identity")
	}
}

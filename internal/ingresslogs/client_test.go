// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

var scope = store.Address{
	AccountID: "acc-00000000000000001", ProjectID: "prj-00000000000000002",
	ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000004",
}

func sampleQuery() Query {
	now := time.Now().Unix()
	return Query{Start: now - 60, End: now, Limit: 2}
}

func sampleEvent(q Query) map[string]any {
	return map[string]any{
		"_time":  time.Unix(q.Start, 0).UTC().Format(time.RFC3339Nano),
		"source": "envoy_access", "account_id": scope.AccountID, "project_id": scope.ProjectID,
		"application_id": scope.ApplicationID, "environment_id": scope.EnvironmentID,
		"method": "GET", "status": "200", "duration_ms": "31", "bytes_received": 12, "bytes_sent": "128",
		"_msg": "private message", "_stream": "private stream", "cookie": "private cookie",
	}
}

func logLine(t *testing.T, data map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestReadSendsTrustedTenantAndExactScope(t *testing.T) {
	query := sampleQuery()
	entry := logLine(t, sampleEvent(query))
	seen := make(chan url.Values, 1)
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != queryPath ||
			r.Header.Get("Accept") != "application/stream+json" ||
			r.Header.Get("X-Iori-Account-Id") != scope.AccountID || r.Header.Get("X-Iori-Application-Id") != scope.ApplicationID ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" || r.Header.Get("ProjectID") != "" {
			t.Error("unexpected private VictoriaLogs request")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		seen <- r.PostForm
		w.Header().Set("Content-Type", "application/stream+json")
		_, _ = w.Write(entry)
	}))
	t.Cleanup(peer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(peer.Certificate())
	client, err := New(peer.URL+queryPath, &tls.Config{RootCAs: roots, Certificates: peer.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	events, err := client.Read(context.Background(), scope, query)
	if err != nil || len(events) != 1 {
		t.Fatalf("unexpected projected result: %v, %v", events, err)
	}
	event := events[0]
	if event.Timestamp.Unix() != query.Start || event.Method != "GET" || event.Status != 200 ||
		event.DurationMS != 31 || event.BytesReceived != 12 || event.BytesSent != 128 {
		t.Fatalf("unexpected event: %+v", event)
	}
	form := <-seen
	want := `source:="envoy_access" AND account_id:="acc-00000000000000001" AND project_id:="prj-00000000000000002" AND application_id:="iap-00000000000000003" AND environment_id:="ien-00000000000000004" | fields _time, source, account_id, project_id, application_id, environment_id, method, status, duration_ms, bytes_received, bytes_sent`
	if !reflect.DeepEqual(form, url.Values{"query": {want}, "start": {time.Unix(query.Start, 0).UTC().Format(time.RFC3339)},
		"end": {time.Unix(query.End, 0).UTC().Format(time.RFC3339)}, "limit": {"2"}, "timeout": {"1s"}, "allow_partial_response": {"false"}}) {
		t.Fatalf("unexpected server-derived query: %v", form)
	}
	public, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"private", "source", "account_id", "project_id", "application_id", "environment_id"} {
		if strings.Contains(string(public), forbidden) {
			t.Fatalf("upstream field escaped projection: %s", public)
		}
	}
}

func TestProjectRejectsMixedOwnershipAndUnsafeOutput(t *testing.T) {
	query := sampleQuery()
	valid := logLine(t, sampleEvent(query))
	for key, value := range map[string]any{
		"source": "app_stdout", "account_id": "foreign", "project_id": "foreign",
		"application_id": "foreign", "environment_id": "foreign",
		"_time":  time.Unix(query.End, 0).UTC().Format(time.RFC3339Nano),
		"method": "raw-method-from-request", "status": "99", "duration_ms": "-1",
		"bytes_received": "1.25", "bytes_sent": "18446744073709551616",
	} {
		t.Run(key, func(t *testing.T) {
			row := sampleEvent(query)
			row[key] = value
			events, err := project(append(append([]byte(nil), valid...), logLine(t, row)...), scope, query)
			if events != nil || err != ErrUnavailable {
				t.Fatalf("a foreign or malformed row escaped, including earlier lines: %v, %v", events, err)
			}
		})
	}
	duplicate := strings.Replace(string(valid), `"account_id":"`, `"account_id":"other","account_id":"`, 1)
	for _, raw := range []string{duplicate, string(valid) + string(valid) + string(valid), "{corrupt\n", strings.TrimSuffix(string(valid), "\n")} {
		events, err := project([]byte(raw), scope, query)
		if events != nil || err != ErrUnavailable {
			t.Fatalf("malformed or oversized batch escaped: %v, %v", events, err)
		}
	}
	missing := sampleEvent(query)
	delete(missing, "account_id")
	if events, err := project(logLine(t, missing), scope, query); events != nil || err != ErrUnavailable {
		t.Fatalf("missing scope escaped: %v, %v", events, err)
	}
}

func TestIngressLogQueryBoundsAndNoResponseEvent(t *testing.T) {
	now := time.Now()
	query := Query{Start: now.Unix() - 900, End: now.Unix(), Limit: 100}
	if !query.Valid(now) {
		t.Fatal("the documented maximum query should be valid")
	}
	row := sampleEvent(query)
	row["method"], row["status"] = "OTHER", "0"
	projected, err := project(logLine(t, row), scope, query)
	if err != nil || len(projected) != 1 || projected[0].Status != 0 || projected[0].Method != "OTHER" {
		t.Fatalf("normalized access events without an HTTP response must be readable: %v, %v", projected, err)
	}
	for _, altered := range []Query{
		{Start: query.Start - 1, End: query.End, Limit: query.Limit},
		{Start: query.Start, End: query.End, Limit: query.Limit + 1},
		{Start: query.Start, End: query.End, Limit: 0},
		{Start: query.Start - 86400, End: query.End - 86400, Limit: query.Limit},
		{Start: query.Start + 1, End: query.End + 1, Limit: query.Limit},
	} {
		if altered.Valid(now) {
			t.Fatalf("accepted query outside the declared bounds: %+v", altered)
		}
	}
}

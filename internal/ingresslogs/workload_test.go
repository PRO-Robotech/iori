// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadWorkloadQueriesOnlyTheRequestedDatabaseAndTenant(t *testing.T) {
	query := sampleQuery()
	row := sampleEvent(query)
	row["source"], row["cluster_id"], row["database_id"] = string(DatabaseLogs), "site-a", "primary"
	row["pod_name"], row["container"], row["stream"] = "db-primary-1", "postgres", "stderr"
	entry := logLine(t, row)
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != queryPath ||
			r.Header.Get("X-Iori-Account-Id") != scope.AccountID || r.Header.Get("X-Iori-Application-Id") != scope.ApplicationID ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" || r.Header.Get("ProjectID") != "" {
			t.Error("unexpected private workload log request")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		const expected = `source:="iori_database" AND account_id:="acc-00000000000000001" AND project_id:="prj-00000000000000002" AND application_id:="iap-00000000000000003" AND environment_id:="ien-00000000000000004" AND database_id:="primary" | fields _time, source, cluster_id, account_id, project_id, application_id, environment_id, database_id, pod_name, container, stream, _msg`
		if r.PostForm.Get("query") != expected || r.PostForm.Get("allow_partial_response") != "false" {
			t.Errorf("unexpected prepared VictoriaLogs form: %v", r.PostForm)
		}
		w.Header().Set("Content-Type", "application/stream+json")
		_, _ = w.Write(entry)
	}))
	t.Cleanup(peer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(peer.Certificate())
	client, err := NewWorkload(peer.URL+queryPath, &tls.Config{RootCAs: roots, Certificates: peer.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	events, err := client.ReadWorkload(t.Context(), scope, DatabaseLogs, "primary", query)
	if err != nil || len(events) != 1 || events[0].Stream != "stderr" || events[0].Message != row["_msg"] {
		t.Fatalf("unexpected parsed log response: %+v, %v", events, err)
	}
}

func TestWorkloadLogProjectionRejectsWrongSourceAndScope(t *testing.T) {
	query := sampleQuery()
	row := sampleEvent(query)
	row["source"], row["cluster_id"], row["database_id"] = string(DatabaseLogs), "site-a", "primary"
	row["pod_name"], row["container"], row["stream"] = "db-primary-1", "postgres", "stdout"
	valid := logLine(t, row)
	result, err := projectWorkload(valid, scope, DatabaseLogs, "primary", query)
	if err != nil || len(result) != 1 || result[0].Container != "postgres" || result[0].Message != row["_msg"] {
		t.Fatalf("unexpected database projection: %+v, %v", result, err)
	}
	for field, value := range map[string]any{
		"source": string(ApplicationLogs), "database_id": "secondary", "environment_id": "foreign",
		"account_id": "foreign", "project_id": "", "application_id": "", "cluster_id": "",
		"stream": "unknown", "_msg": strings.Repeat("x", maxWorkloadMessage+1),
	} {
		t.Run(field, func(t *testing.T) {
			before := row[field]
			row[field] = value
			defer func() { row[field] = before }()
			mixed := append(append([]byte(nil), valid...), logLine(t, row)...)
			if events, err := projectWorkload(mixed, scope, DatabaseLogs, "primary", query); events != nil || err != ErrUnavailable {
				t.Fatalf("mixed or malformed batch leaked rows: %+v, %v", events, err)
			}
		})
	}
	row["source"] = string(ApplicationLogs)
	if events, err := projectWorkload(logLine(t, row), scope, ApplicationLogs, "", query); events != nil || err != ErrUnavailable {
		t.Fatalf("database log was projected for application: %+v, %v", events, err)
	}
	delete(row, "database_id")
	if events, err := projectWorkload(logLine(t, row), scope, ApplicationLogs, "", query); len(events) != 1 || err != nil {
		t.Fatalf("valid application log was rejected: %+v, %v", events, err)
	}
}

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
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

func databaseLogFixture(q Query) (contract.Ownership, databaseLogSelector, map[string]any) {
	now := time.Now().UTC()
	ownership := contract.Ownership{ClusterID: "site-a", ClusterName: "iori-000000000000000000000000-pg",
		ClusterUID: "00000000-0000-4000-8000-000000000007", DatabaseUID: "00000000-0000-4000-8000-000000000008",
		PodUID: "00000000-0000-4000-8000-000000000009", PodName: "iori-000000000000000000000000-pg-1",
		Since: time.Unix(q.Start+1, 123).UTC(), ObservedAt: now, FreshUntil: now.Add(5 * time.Second)}
	selector := databaseLogSelector{"primary", ownership.ClusterID, ownership.ClusterUID, ownership.DatabaseUID, ownership.PodUID, ownership.PodName}
	row := sampleEvent(q)
	row["source"], row["cluster_id"], row["database_id"] = string(DatabaseLogs), selector.cluster, selector.request
	row["cnpg_cluster_uid"], row["cnpg_database_uid"], row["pod_uid"] = selector.clusterUID, selector.databaseUID, selector.podUID
	row["pod_name"], row["container"], row["stream"] = selector.pod, "postgres", "stdout"
	row["sqlstate"], row["severity"], row["_time"] = "23505", "ERROR", ownership.Since.Format(time.RFC3339Nano)
	row["_msg"], row["query"], row["detail"] = "fixture SQL", "fixture password", "fixture DSN"
	return ownership, selector, row
}

func TestReadDatabaseQueriesExactLifetimeAndReturnsOnlyDiagnostics(t *testing.T) {
	query := sampleQuery()
	ownership, selectDB, row := databaseLogFixture(query)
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
		const expected = `source:="iori_database" AND account_id:="acc-00000000000000001" AND project_id:="prj-00000000000000002" AND application_id:="iap-00000000000000003" AND environment_id:="ien-00000000000000004" AND database_id:="primary" AND cluster_id:="site-a" AND cnpg_cluster_uid:="00000000-0000-4000-8000-000000000007" AND cnpg_database_uid:="00000000-0000-4000-8000-000000000008" AND pod_uid:="00000000-0000-4000-8000-000000000009" AND pod_name:="iori-000000000000000000000000-pg-1" AND container:="postgres" AND stream:="stdout" | fields _time, source, account_id, project_id, application_id, environment_id, database_id, cluster_id, cnpg_cluster_uid, cnpg_database_uid, pod_uid, pod_name, container, stream, severity, sqlstate`
		address, limit := ValidateQueryForm(r.PostForm, time.Now())
		if r.PostForm.Get("query") != expected || r.PostForm.Get("allow_partial_response") != "false" || address != scope || limit != maxWorkloadReply ||
			r.PostForm.Get("start") != ownership.Since.Format(time.RFC3339Nano) ||
			r.PostForm.Get("end") != time.Unix(query.End, -1).UTC().Format(time.RFC3339Nano) {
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
	events, err := client.ReadDatabase(t.Context(), scope, selectDB.request, ownership, query)
	if err != nil || len(events) != 1 || events[0].Stream != "stdout" || events[0].Message != "ERROR 23505 unique constraint violation" {
		t.Fatalf("unexpected parsed log response: %+v, %v", events, err)
	}
	if events, err := client.ReadWorkload(t.Context(), scope, DatabaseLogs, selectDB.request, query); err != ErrUnavailable || events != nil {
		t.Fatalf("unqualified DB logs were accepted: %+v, %v", events, err)
	}
	form := queryForm(query, scopeExpression(string(DatabaseLogs), scope)+` AND database_id:="primary" | fields _time, _msg`)
	if _, limit := ValidateQueryForm(form, time.Now()); limit != 0 {
		t.Fatal("legacy database log query was accepted")
	}
}

func TestDatabaseLogProjectionRejectsReusedNamesAndMixedRows(t *testing.T) {
	query := sampleQuery()
	ownership, selector, row := databaseLogFixture(query)
	end := time.Unix(query.End, 0)
	parse := func(raw []byte) ([]WorkloadEvent, error) {
		return scanWorkload(raw, query.Limit, func(line []byte) (WorkloadEvent, bool) {
			return selector.event(line, scope, ownership.Since, end)
		})
	}
	valid := logLine(t, row)
	result, err := parse(valid)
	if err != nil || len(result) != 1 || result[0].Container != "postgres" || !strings.HasPrefix(result[0].Message, "ERROR 23505") {
		t.Fatalf("unexpected database projection: %+v, %v", result, err)
	}
	for field, value := range map[string]any{
		"source": string(ApplicationLogs), "database_id": "secondary", "environment_id": "foreign",
		"account_id": "foreign", "project_id": "", "application_id": "", "cluster_id": "",
		"stream": "stderr", "severity": "FATAL", "sqlstate": "P0001", "container": "app",
		"cnpg_cluster_uid": "00000000-0000-4000-8000-000000000001", "cnpg_database_uid": "00000000-0000-4000-8000-000000000002",
		"pod_uid": "00000000-0000-4000-8000-000000000003", "_time": ownership.Since.Add(-time.Nanosecond).Format(time.RFC3339Nano),
	} {
		t.Run(field, func(t *testing.T) {
			before := row[field]
			row[field] = value
			defer func() { row[field] = before }()
			mixed := append(append([]byte(nil), valid...), logLine(t, row)...)
			if events, err := parse(mixed); events != nil || err != ErrUnavailable {
				t.Fatalf("mixed or malformed batch leaked rows: %+v, %v", events, err)
			}
		})
	}
	row["source"] = string(ApplicationLogs)
	if events, err := projectWorkload(logLine(t, row), scope, ApplicationLogs, query); events != nil || err != ErrUnavailable {
		t.Fatalf("database log was projected for application: %+v, %v", events, err)
	}
	delete(row, "database_id")
	if events, err := projectWorkload(logLine(t, row), scope, ApplicationLogs, query); len(events) != 1 || err != nil {
		t.Fatalf("valid application log was rejected: %+v, %v", events, err)
	}
}

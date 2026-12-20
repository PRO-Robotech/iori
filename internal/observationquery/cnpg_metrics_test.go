// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestTypedCNPGMetricsProxyRestrictsSelector(t *testing.T) {
	const cluster = "iori-fedcba987654321001234567-pg"
	const clusterUID = "00000000-0000-4000-8000-000000000012"
	const podUID = "00000000-0000-4000-8000-000000000123"
	var exports atomic.Int32
	expected := `{__name__=~"` + strings.Join(contract.Metrics(), "|") + `",cluster_id="test-cluster",cnpg_cluster="` + cluster +
		`",cnpg_cluster_uid="` + clusterUID + `",namespace="prt-cnpg",pod="` + cluster + `-1",pod_uid="` + podUID +
		`",cnpg_role="primary",container="postgres",datname="application"}`
	upstream := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		exports.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != cnpgmetrics.ExportPath || r.ParseForm() != nil ||
			len(r.PostForm) != 3 || r.PostForm.Get("match[]") != expected || len(r.Header.Values("Authorization")) != 0 {
			t.Error("private backend did not enforce the typed CNPG export")
		}
		w.Header().Set("Content-Type", cnpgmetrics.StreamType+"; charset=utf-8")
	})
	handler := newQueryHandler(func() (*observationregistry.Registry, error) {
		t.Error("database metrics depended on an HTTP route binding")
		return nil, nil
	}, upstream)
	handler.workloadCluster = "test-cluster"
	now := time.Now().Add(-time.Second)
	form := url.Values{"cluster": {"test-cluster"}, "clusterName": {cluster}, "clusterUid": {clusterUID},
		"podName": {cluster + "-1"}, "pod": {podUID},
		"start": {fmt.Sprint(now.Add(-15 * time.Minute).UnixMilli())}, "end": {fmt.Sprint(now.UnixMilli())}}
	for _, tc := range []struct {
		name string
		path string
		code int
		edit func(url.Values)
	}{
		{name: "allowed exact window", path: cnpgmetrics.QueryPath, code: http.StatusOK},
		{name: "raw backend path", path: cnpgmetrics.ExportPath, code: http.StatusNotFound},
		{name: "user supplied selector", path: cnpgmetrics.QueryPath, code: http.StatusBadRequest,
			edit: func(v url.Values) { v.Set("match[]", "arbitrary_query") }},
		{name: "foreign installation cluster", path: cnpgmetrics.QueryPath, code: http.StatusBadRequest,
			edit: func(v url.Values) { v.Set("cluster", "wrong-cluster") }},
		{name: "different Pod name", path: cnpgmetrics.QueryPath, code: http.StatusBadRequest,
			edit: func(v url.Values) { v.Set("podName", "unrelated-1") }},
		{name: "several Pod UIDs", path: cnpgmetrics.QueryPath, code: http.StatusBadRequest,
			edit: func(v url.Values) { v.Add("pod", clusterUID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, _ := url.ParseQuery(form.Encode())
			if tc.edit != nil {
				tc.edit(args)
			}
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(args.Encode()))
			r.Header.Set("Content-Type", formType)
			r.Header.Set("Accept", cnpgmetrics.StreamType)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("HTTP %d, want %d", w.Code, tc.code)
			}
		})
	}
	if exports.Load() != 1 {
		t.Fatalf("upstream export count = %d", exports.Load())
	}
}

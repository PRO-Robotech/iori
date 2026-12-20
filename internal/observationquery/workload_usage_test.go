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

	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

func TestTypedWorkloadUsageProxy(t *testing.T) {
	const pod = "12345678-abcd-4234-abcd-123456789abc"
	var exports atomic.Int32
	upstream := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		exports.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != workloadusage.PromExport || r.ParseForm() != nil ||
			len(r.PostForm) != 3 || !strings.Contains(r.PostForm.Get("match[]"), `cluster_id="test-cluster",pod_uid=~"`+pod+`"`) ||
			r.Header.Get("Authorization") != "" || r.Header.Get("AccountID") != "" {
			t.Error("private resource endpoint did not generate its own scoped export")
		}
		w.Header().Set("Content-Type", "application/stream+json; charset=utf-8")
	})
	handler := newQueryHandler(func() (*observationregistry.Registry, error) {
		t.Error("worker resources depended on an HTTP route binding")
		return nil, nil
	}, upstream)
	handler.workloadCluster = "test-cluster"
	now := time.Now().UTC().Truncate(time.Millisecond)
	form := url.Values{
		"cluster": {"test-cluster"}, "pod": {pod},
		"start": {fmt.Sprint(now.Add(-40 * time.Second).UnixMilli())}, "end": {fmt.Sprint(now.UnixMilli())},
	}
	request := func(code int, path string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", formType)
		r.Header.Set("Accept", workloadusage.StreamType)
		r.Header.Set("Authorization", "Bearer local-fixture")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, code, w.Body.String())
		}
	}
	request(http.StatusOK, workloadusage.QueryPath)
	request(http.StatusNotFound, workloadusage.PromExport)
	form.Set("cluster", "other-cluster")
	request(http.StatusBadRequest, workloadusage.QueryPath)
	form.Set("cluster", "test-cluster")
	form.Set("match[]", "unrelated_metric")
	request(http.StatusBadRequest, workloadusage.QueryPath)
	if exports.Load() != 1 {
		t.Fatal("a refused or unscoped request reached Victoria")
	}
}

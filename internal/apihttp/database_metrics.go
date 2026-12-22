// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/httpquery"
)

const databaseMetricsOperation = "DatabaseMetrics_Read"

var databaseMetricsPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/databaseRequests/([^/:]+)/metrics$`)

func (e *edge) serveDatabaseMetrics(w http.ResponseWriter, r *http.Request) {
	window, ok := parseDatabaseMetricsQuery(r.URL.RawQuery)
	if !ok {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"provide start and end once each as positive Unix seconds", "fix_input", false))
		return
	}
	target := databaseMetricsPath.FindStringSubmatch(r.URL.Path)
	result, err := e.observability.ReadDatabaseMetrics(r.Context(), target[1], target[2], window)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func parseDatabaseMetricsQuery(raw string) (contract.PublicWindow, bool) {
	if len(raw) > 128 {
		return contract.PublicWindow{}, false
	}
	v, err := url.ParseQuery(raw)
	if err != nil || len(v) != 2 {
		return contract.PublicWindow{}, false
	}
	start, startOK := httpquery.SinglePositiveInt64(v["start"])
	end, endOK := httpquery.SinglePositiveInt64(v["end"])
	return contract.PublicWindow{Start: start, End: end}, startOK && endOK
}

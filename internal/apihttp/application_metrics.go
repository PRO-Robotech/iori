// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
)

const applicationMetricsOperation = "ApplicationMetrics_Read"

var applicationMetricsPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/metrics$`)

func (e *edge) serveApplicationMetrics(w http.ResponseWriter, r *http.Request) {
	query, ok := parseApplicationMetricsQuery(r.URL.RawQuery)
	if !ok {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"provide metric, start, end and step once each", "fix_input", false))
		return
	}
	environmentID := applicationMetricsPath.FindStringSubmatch(r.URL.Path)[1]
	series, err := e.observability.ReadApplicationMetrics(r.Context(), environmentID, query)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(series)
}

func parseApplicationMetricsQuery(raw string) (appmetrics.Query, bool) {
	if len(raw) > 256 {
		return appmetrics.Query{}, false
	}
	params, err := url.ParseQuery(raw)
	if err != nil || len(params) != 4 || len(params["metric"]) != 1 {
		return appmetrics.Query{}, false
	}
	query := appmetrics.Query{Metric: params["metric"][0]}
	for _, field := range []struct {
		key   string
		value *int64
	}{
		{"start", &query.Start}, {"end", &query.End}, {"step", &query.Step},
	} {
		value, ok := positiveQueryInteger(params[field.key])
		if !ok {
			return appmetrics.Query{}, false
		}
		*field.value = value
	}
	return query, true
}

func positiveQueryInteger(values []string) (int64, bool) {
	if len(values) != 1 || !positiveDecimal(values[0]) {
		return 0, false
	}
	value, _ := strconv.ParseInt(values[0], 10, 64)
	return value, true
}

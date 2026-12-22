// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"net/http"
	"regexp"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

const applicationMetricsOperation = "ApplicationMetrics_Read"

var applicationMetricsPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/metrics$`)

func (e *edge) serveApplicationMetrics(w http.ResponseWriter, r *http.Request, actor access.Actor) {
	query, ok := contract.ParseQuery(r.URL.RawQuery)
	if !ok {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"provide metric, start, end and step once each", "fix_input", false))
		return
	}
	environmentID := applicationMetricsPath.FindStringSubmatch(r.URL.Path)[1]
	ctx, ok := metricsgrant.Relay(r.Context(), r, actor, query)
	if !ok {
		writeError(w, apierror.Forbidden())
		return
	}
	series, err := e.observability.ReadApplicationMetrics(ctx, environmentID, query)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(series)
}

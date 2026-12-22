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
	"github.com/PRO-Robotech/iori/internal/httpquery"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
)

const ingressLogsOperation = "IngressLogs_Read"

var ingressLogsPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/ingressLogs$`)

func (e *edge) serveIngressLogs(w http.ResponseWriter, r *http.Request) {
	query, ok := parseIngressLogsQuery(r.URL.RawQuery)
	if !ok {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"provide start, end and limit once each", "fix_input", false))
		return
	}
	environmentID := ingressLogsPath.FindStringSubmatch(r.URL.Path)[1]
	page, err := e.observability.ReadIngressLogs(r.Context(), environmentID, query)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func parseIngressLogsQuery(raw string) (ingresslogs.Query, bool) {
	if len(raw) > 256 {
		return ingresslogs.Query{}, false
	}
	params, err := url.ParseQuery(raw)
	if err != nil || len(params) != 3 {
		return ingresslogs.Query{}, false
	}
	return parseLogWindow(params)
}

func parseLogWindow(params url.Values) (ingresslogs.Query, bool) {
	start, startOK := httpquery.SinglePositiveInt64(params["start"])
	end, endOK := httpquery.SinglePositiveInt64(params["end"])
	limit, limitOK := httpquery.SinglePositiveInt64(params["limit"])
	return ingresslogs.Query{Start: start, End: end, Limit: limit}, startOK && endOK && limitOK
}

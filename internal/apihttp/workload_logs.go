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
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
)

const (
	buildLogsOperation       = "BuildLogs_Read"
	applicationLogsOperation = "ApplicationLogs_Read"
	databaseLogsOperation    = "DatabaseLogs_Read"
)

var workloadLogsPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/(buildLogs|applicationLogs|databaseLogs)$`)

func workloadLogsOperation(path string) string {
	match := workloadLogsPath.FindStringSubmatch(path)
	if match == nil {
		return ""
	}
	switch match[2] {
	case "buildLogs":
		return buildLogsOperation
	case "applicationLogs":
		return applicationLogsOperation
	default:
		return databaseLogsOperation
	}
}

func (e *edge) serveWorkloadLogs(w http.ResponseWriter, r *http.Request, operation string) {
	var source ingresslogs.WorkloadSource
	switch operation {
	case buildLogsOperation:
		source = ingresslogs.BuildLogs
	case applicationLogsOperation:
		source = ingresslogs.ApplicationLogs
	case databaseLogsOperation:
		source = ingresslogs.DatabaseLogs
	}
	query, database, ok := parseWorkloadLogsQuery(r.URL.RawQuery, source)
	if !ok {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"provide start, end and limit once each and database only for database logs", "fix_input", false))
		return
	}
	environmentID := workloadLogsPath.FindStringSubmatch(r.URL.Path)[1]
	page, err := e.observability.ReadWorkloadLogs(r.Context(), environmentID, source, database, query)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func parseWorkloadLogsQuery(raw string, source ingresslogs.WorkloadSource) (ingresslogs.Query, string, bool) {
	if len(raw) > 256 {
		return ingresslogs.Query{}, "", false
	}
	params, err := url.ParseQuery(raw)
	if err != nil {
		return ingresslogs.Query{}, "", false
	}
	var database string
	if source == ingresslogs.DatabaseLogs {
		values := params["database"]
		if len(values) != 1 {
			return ingresslogs.Query{}, "", false
		}
		database = values[0]
		delete(params, "database")
	}
	if len(params) != 3 || !source.ValidDatabase(database) {
		return ingresslogs.Query{}, "", false
	}
	query, ok := parseLogWindow(params)
	return query, database, ok
}

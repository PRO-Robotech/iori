// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

import (
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ValidateQueryForm accepts only the request shapes emitted by Read and
// ReadWorkload. It returns the scope and maximum reply size, or zero on failure.
func ValidateQueryForm(form url.Values, now time.Time) (store.Address, int64) {
	raw := form.Get("query")
	var address store.Address
	var source string
	if _, err := fmt.Sscanf(raw, "source:=%q AND account_id:=%q AND project_id:=%q AND application_id:=%q AND environment_id:=%q",
		&source, &address.AccountID, &address.ProjectID, &address.ApplicationID, &address.EnvironmentID); err != nil {
		return store.Address{}, 0
	}
	start, _ := time.Parse(time.RFC3339, form.Get("start"))
	end, _ := time.Parse(time.RFC3339, form.Get("end"))
	limit, _ := strconv.ParseInt(form.Get("limit"), 10, 64)
	if source == string(DatabaseLogs) {
		if validateDatabaseLogForm(form, address, start, end, now, limit) {
			return address, maxWorkloadReply
		}
		return store.Address{}, 0
	}
	query := Query{Start: start.Unix(), End: end.Unix(), Limit: limit}
	expected, maxBytes := expression(address), int64(maxReply)
	if source != dataset {
		workload := WorkloadSource(source)
		if !workload.ValidDatabase("") {
			return store.Address{}, 0
		}
		expected, maxBytes = workloadExpression(address, workload), maxWorkloadReply
	}
	if !observabilityhttp.ValidReadWindow(now, query.End, query.Valid) || queryForm(query, expected).Encode() != form.Encode() {
		return store.Address{}, 0
	}
	return address, maxBytes
}

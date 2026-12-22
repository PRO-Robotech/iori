// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package appmetrics reads aggregate application signals from a private metrics backend.
package appmetrics

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	RequestRate = contract.RequestRate
	HTTP5xxRate = contract.HTTP5xxRate
)

type Query = contract.Query
type Sample = contract.Sample
type Interval = contract.Interval
type Series = contract.Series

func expression(query Query, addr store.Address) (string, bool) {
	if addr.AccountID == "" || addr.ProjectID == "" || addr.ApplicationID == "" || addr.EnvironmentID == "" {
		return "", false
	}
	selector := "account_id=" + strconv.Quote(addr.AccountID) +
		",project_id=" + strconv.Quote(addr.ProjectID) +
		",application_id=" + strconv.Quote(addr.ApplicationID) +
		",environment_id=" + strconv.Quote(addr.EnvironmentID)
	if query.Metric == HTTP5xxRate {
		selector += `,status_class="5xx"`
	}
	return "sum(rate(iori_gateway_http_requests_total{" + selector + "}[5m]))", true
}

// ValidateQueryForm accepts only the request shapes emitted by Read. It returns
// the four scope dimensions and the maximum successful reply size, or zero on failure.
func ValidateQueryForm(form url.Values, now time.Time) (store.Address, int64) {
	raw := form.Get("query")
	var address store.Address
	if _, err := fmt.Sscanf(raw, "sum(rate(iori_gateway_http_requests_total{account_id=%q,project_id=%q,application_id=%q,environment_id=%q",
		&address.AccountID, &address.ProjectID, &address.ApplicationID, &address.EnvironmentID); err != nil {
		return store.Address{}, 0
	}
	query := Query{Metric: RequestRate}
	if strings.HasSuffix(raw, `,status_class="5xx"}[5m]))`) {
		query.Metric = HTTP5xxRate
	}
	query.Start, _ = strconv.ParseInt(form.Get("start"), 10, 64)
	query.End, _ = strconv.ParseInt(form.Get("end"), 10, 64)
	query.Step, _ = strconv.ParseInt(form.Get("step"), 10, 64)
	expected, ok := expression(query, address)
	if !ok || !observabilityhttp.ValidReadWindow(now, query.End, query.Valid) || queryForm(query, expected).Encode() != form.Encode() {
		return store.Address{}, 0
	}
	return address, maxReply
}

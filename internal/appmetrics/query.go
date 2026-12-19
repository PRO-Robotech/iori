// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package appmetrics reads aggregate application signals from a private metrics backend.
package appmetrics

import (
	"strconv"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	RequestRate = contract.RequestRate
	HTTP5xxRate = contract.HTTP5xxRate
)

type Query = contract.Query
type Sample = contract.Sample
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

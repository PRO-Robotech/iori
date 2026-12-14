// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package appmetrics reads aggregate application signals from a private metrics backend.
package appmetrics

import (
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	RequestRate = "request-rate"
	HTTP5xxRate = "http-5xx-rate"

	maxLookbackSeconds = int64(7 * 24 * time.Hour / time.Second)
	maxRangeSeconds    = int64(24 * time.Hour / time.Second)
	minStepSeconds     = 15
	maxStepSeconds     = 3600
	maxSamples         = 1441
)

type Query struct {
	Metric string `json:"metric"`
	Start  int64  `json:"start"`
	End    int64  `json:"end"`
	Step   int64  `json:"step"`
}

type Sample struct {
	Timestamp int64   `json:"timestamp"`
	Value     float64 `json:"value"`
}

type Series struct {
	Query
	Samples []Sample `json:"samples"`
}

// Valid bounds the time, number of evaluations and supported signals.
func (q Query) Valid(now time.Time) bool {
	if q.Metric != RequestRate && q.Metric != HTTP5xxRate {
		return false
	}
	nowSeconds := now.Unix()
	return q.Start > 0 && q.Start >= nowSeconds-maxLookbackSeconds &&
		q.Start < q.End && q.End <= nowSeconds && q.End-q.Start <= maxRangeSeconds &&
		q.Step >= minStepSeconds && q.Step <= maxStepSeconds && q.pointCount() <= maxSamples
}

func (q Query) pointCount() int64 {
	return (q.End-q.Start)/q.Step + 1
}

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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the HTTP series shared by Iori and its CLI.
package contract

import "time"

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
		q.Step >= minStepSeconds && q.Step <= maxStepSeconds && q.PointCount() <= maxSamples
}

// PointCount is the largest number of samples for the requested window.
func (q Query) PointCount() int64 {
	if q.Step <= 0 || q.Start <= 0 || q.Start >= q.End {
		return 0
	}
	return (q.End-q.Start)/q.Step + 1
}

// Contains checks the requested evaluation grid. Missing samples are allowed.
func (q Query) Contains(timestamp, previous int64) bool {
	return q.Step > 0 && timestamp >= q.Start && timestamp <= q.End && timestamp > previous && (timestamp-q.Start)%q.Step == 0
}

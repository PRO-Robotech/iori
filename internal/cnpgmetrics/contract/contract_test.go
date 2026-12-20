// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"math"
	"testing"
	"time"
)

func TestCNPGMetricsContractExactSeriesAndSamples(t *testing.T) {
	now := time.UnixMilli(1234567890000)
	q := Query{Start: now.Add(-MaxWindow).UnixMilli(), End: now.UnixMilli()}
	if !q.Valid(now) || (Query{Start: q.Start - 1, End: q.End}).Valid(now) ||
		(Query{Start: now.Add(-MaxLookback).UnixMilli() - 1, End: now.Add(-MaxLookback).UnixMilli()}).Valid(now) {
		t.Fatal("unexpected query limits")
	}
	fixture := func() Result {
		r := Result{Query: q}
		for _, name := range Metrics() {
			r.Series = append(r.Series, Series{Metric: name, Samples: []Sample{}})
		}
		r.Series[0].Samples = []Sample{{TimestampMillis: q.Start, Value: 0}, {TimestampMillis: q.End, Value: 1}}
		return r
	}
	if !fixture().Valid(q) {
		t.Fatal("complete result rejected")
	}
	for _, tc := range []struct {
		name  string
		alter func(*Result)
	}{
		{"wrong window", func(r *Result) { r.End-- }},
		{"missing signal", func(r *Result) { r.Series = r.Series[:6] }},
		{"duplicate signal", func(r *Result) { r.Series[1].Metric = r.Series[0].Metric }},
		{"null samples", func(r *Result) { r.Series[4].Samples = nil }},
		{"early timestamp", func(r *Result) { r.Series[0].Samples[0].TimestampMillis-- }},
		{"duplicate timestamp", func(r *Result) { r.Series[0].Samples[1].TimestampMillis = q.Start }},
		{"negative", func(r *Result) { r.Series[0].Samples[0].Value = -1 }},
		{"NaN", func(r *Result) { r.Series[0].Samples[0].Value = math.NaN() }},
		{"infinite", func(r *Result) { r.Series[0].Samples[0].Value = math.Inf(1) }},
		{"too many points", func(r *Result) { r.Series[0].Samples = make([]Sample, MaxSamples+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := fixture()
			tc.alter(&result)
			if result.Valid(q) {
				t.Fatal("invalid result accepted")
			}
		})
	}
}

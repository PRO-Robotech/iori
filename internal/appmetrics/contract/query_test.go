// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestParseQuery(t *testing.T) {
	const window = "&start=1700000000&end=1700000300&step=30"
	for _, test := range []struct {
		name string
		raw  string
		want Query
	}{
		{"request rate", "metric=request-rate" + window, Query{Metric: RequestRate, Start: 1700000000, End: 1700000300, Step: 30}},
		{"reordered and escaped", "step=%33%30&end=1700000300&metri%63=http%2d5xx-rate&start=1700000000", Query{Metric: HTTP5xxRate, Start: 1700000000, End: 1700000300, Step: 30}},
		{"maximum int64", "metric=request-rate&start=1&end=9223372036854775807&step=15", Query{Metric: RequestRate, Start: 1, End: math.MaxInt64, Step: 15}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, ok := ParseQuery(test.raw); !ok || got != test.want {
				t.Errorf("ParseQuery(%q) = %+v, %t; want %+v, true", test.raw, got, ok, test.want)
			}
		})
	}

	t.Run("maximum raw length", func(t *testing.T) {
		metric := strings.Repeat("a", 256-len("metric="+window))
		if got, ok := ParseQuery("metric=" + metric + window); !ok || got.Metric != metric {
			t.Errorf("256-byte query = %+v, %t; want accepted metric %q", got, ok, metric)
		}
	})
}

func TestParseQueryRejectsInvalidSyntax(t *testing.T) {
	const valid = "metric=request-rate&start=1700000000&end=1700000300&step=30"
	for _, test := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"missing metric", strings.TrimPrefix(valid, "metric=request-rate&")},
		{"missing step", strings.TrimSuffix(valid, "&step=30")},
		{"unknown key replacing end", strings.Replace(valid, "&end=", "&stop=", 1)},
		{"extra key", valid + "&tenant=external"},
		{"duplicate metric", valid + "&metric=http-5xx-rate"},
		{"duplicate encoded key", valid + "&st%65p=60"},
		{"invalid escape", valid + "%"},
		{"invalid separator", strings.Replace(valid, "&step=", ";step=", 1)},
		{"over raw length limit", valid + strings.Repeat("&", 257-len(valid))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, ok := ParseQuery(test.raw); ok || got != (Query{}) {
				t.Errorf("ParseQuery(%q) = %+v, %t; want zero Query, false", test.raw, got, ok)
			}
		})
	}

	for _, value := range []string{"", "0", "030", "-30", "%2B30", "+30", "30.0", "3e1", "9223372036854775808"} {
		t.Run("step="+value, func(t *testing.T) {
			raw := strings.TrimSuffix(valid, "30") + value
			if got, ok := ParseQuery(raw); ok || got != (Query{}) {
				t.Errorf("ParseQuery(%q) = %+v, %t; want zero Query, false", raw, got, ok)
			}
		})
	}
}

func TestParseQueryLeavesMetricAndWindowToValid(t *testing.T) {
	now := time.Unix(1700000300, 0)
	for _, raw := range []string{
		"metric=unknown&start=1700000000&end=1700000300&step=30",
		"metric=request-rate&start=1700000000&end=1700000301&step=30",
		"metric=request-rate&start=1700000000&end=1700000300&step=1",
	} {
		got, ok := ParseQuery(raw)
		if !ok || got.Valid(now) {
			t.Errorf("ParseQuery(%q) = %+v, %t; want parsed and invalid at %s", raw, got, ok, now)
		}
	}
}

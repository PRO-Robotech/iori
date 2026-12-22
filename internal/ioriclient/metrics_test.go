// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
)

func TestReadMetricRejectsOutOfScopeQueriesBeforeTransport(t *testing.T) {
	var count atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(500)
	})
	now := time.Now().Unix()
	q := contract.Query{Metric: contract.RequestRate, Start: now - 60, End: now, Step: 15}
	for _, tc := range []struct {
		env string
		q   contract.Query
	}{
		{testEnv + "/other", q}, {"", q},
		{testEnv, contract.Query{Metric: "{any}", Start: q.Start, End: q.End, Step: q.Step}},
		{testEnv, contract.Query{Metric: q.Metric, Start: q.Start, End: q.End + 3600, Step: q.Step}},
		{testEnv, contract.Query{Metric: q.Metric, Start: q.Start, End: q.End, Step: 0}},
	} {
		if _, _, err := c.ReadApplicationMetrics(t.Context(), tc.env, tc.q); err == nil || ExitCode(err) != 2 {
			t.Fatalf("invalid query accepted: %v", err)
		}
	}
	if count.Load() != 0 {
		t.Fatal("invalid scope reached the network")
	}
}

func TestMetricSeriesRequiresExactEchoAndFiniteSortedSamples(t *testing.T) {
	q := contract.Query{Metric: contract.RequestRate, Start: 100, End: 160, Step: 30}
	const prefix = `{"metric":"request-rate","start":100,"end":160,"step":30,"samples":`
	const good = prefix + `[{"timestamp":100,"value":0},{"timestamp":160,"value":3.5}]}`
	series, err := decodeMetricSeries([]byte(good), q)
	if err != nil || series.Query != q || series.Coverage != nil || len(series.Samples) != 2 || series.Samples[0].Value != 0 || series.Samples[1].Value != 3.5 {
		t.Fatalf("sparse series %v %v", series, err)
	}
	empty, err := decodeMetricSeries([]byte(prefix+"[]}"), q)
	if err != nil || empty.Samples == nil || len(empty.Samples) != 0 {
		t.Fatalf("empty series %v %v", empty, err)
	}
	for name, distorted := range map[string]string{
		"metric":           strings.Replace(good, "request-rate", "http-5xx-rate", 1),
		"start":            strings.Replace(good, "100", "101", 1),
		"step":             strings.Replace(good, "30", "15", 1),
		"end":              strings.Replace(good, "160", "190", 1),
		"alias":            strings.Replace(good, "samples", "Samples", 1),
		"dup":              strings.Replace(good, `"start":100`, `"start":100,"start":100`, 1),
		"inner dup":        strings.Replace(good, `"value":0`, `"value":0,"value":0`, 1),
		"unknown":          strings.Replace(good, `"value":0`, `"value":0,"message":"hidden"`, 1),
		"no value":         strings.Replace(good, `"value":0`, `"Value":0`, 1),
		"null value":       strings.Replace(good, `"value":0`, `"value":null`, 1),
		"missing":          prefix + "null}",
		"bad grid":         strings.Replace(good, `"timestamp":100`, `"timestamp":115`, 1),
		"before":           strings.Replace(good, `"timestamp":100`, `"timestamp":70`, 1),
		"after":            strings.Replace(good, `"timestamp":160`, `"timestamp":190`, 1),
		"duplicate sample": strings.Replace(good, `"timestamp":160`, `"timestamp":100`, 1),
		"reversed":         prefix + `[{"timestamp":130,"value":0},{"timestamp":100,"value":1}]}`,
		"negative":         strings.Replace(good, "3.5", "-0.5", 1),
		"infinite":         strings.Replace(good, "3.5", "1e309", 1),
		"oversize":         strings.Repeat(" ", 256<<10) + good,
		"trailing":         good + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeMetricSeries([]byte(distorted), q)
			if err == nil || len(got.Samples) != 0 || strings.Contains(err.Error(), "hidden") {
				t.Fatalf("unsafe response %v: %v", got, err)
			}
		})
	}
	if _, err := json.Marshal(series); err != nil {
		t.Fatal(err)
	}
}

func TestMetricSeriesDecodesOptionalCoverageStrictly(t *testing.T) {
	q := contract.Query{Metric: contract.RequestRate, Start: 100, End: 227, Step: 30}
	const prefix = `{"metric":"request-rate","start":100,"end":227,"step":30,`
	const coverage = `"coverage":[{"start":100,"end":130},{"start":160,"end":220}]`
	const samples = `"samples":[{"timestamp":130,"value":0},{"timestamp":190,"value":5}]`
	want := []contract.Interval{{Start: 100, End: 130}, {Start: 160, End: 220}}
	for _, rows := range []string{samples, `"samples":[]`} {
		series, err := decodeMetricSeries([]byte(prefix+rows+","+coverage+"}"), q)
		if err != nil || !slices.Equal(series.Coverage, want) || series.Samples == nil {
			t.Fatalf("explicit coverage not preserved: %+v, %v", series, err)
		}
	}
	for name, fields := range map[string]string{
		"alias":            samples + "," + strings.Replace(coverage, `"coverage"`, `"Coverage"`, 1),
		"duplicate":        samples + "," + coverage + "," + coverage,
		"nested alias":     samples + "," + strings.Replace(coverage, `"start"`, `"Start"`, 1),
		"nested extra":     samples + "," + strings.Replace(coverage, `"start":100`, `"start":100,"tenant":17`, 1),
		"nested duplicate": samples + "," + strings.Replace(coverage, `"start":100`, `"start":100,"start":100`, 1),
		"unknown together": samples + "," + coverage + `,"tenant":17`,
		"null":             samples + `,"coverage":null`,
		"empty":            samples + `,"coverage":[]`,
		"null endpoint":    samples + `,"coverage":[{"start":null,"end":130}]`,
		"null interval":    samples + `,"coverage":[null]`,
		"wrong type":       samples + `,"coverage":{"start":100,"end":130}`,
		"off grid end":     samples + "," + strings.Replace(coverage, `"end":220`, `"end":227`, 1),
		"unmerged":         samples + "," + strings.Replace(coverage, `"start":160`, `"start":130`, 1),
		"left sample":      strings.Replace(samples, `"timestamp":130`, `"timestamp":100`, 1) + "," + coverage,
		"gap sample":       strings.Replace(samples, `"timestamp":190`, `"timestamp":160`, 1) + "," + coverage,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := decodeMetricSeries([]byte(prefix+fields+"}"), q); err == nil || got.Coverage != nil || got.Samples != nil {
				t.Fatalf("invalid coverage accepted: %+v, %v", got, err)
			}
		})
	}
}

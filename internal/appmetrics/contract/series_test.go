// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"math"
	"slices"
	"testing"
)

func TestExplicitCoverageRequiresCanonicalWholeBuckets(t *testing.T) {
	q := Query{Metric: RequestRate, Start: 100, End: 195, Step: 15}
	coverage := []Interval{{Start: 100, End: 130}, {Start: 145, End: 175}}
	samples := []Sample{{Timestamp: 130, Value: 0}, {Timestamp: 160, Value: 2.5}}
	if !(Series{Query: q, Coverage: coverage, Samples: samples}).ValidCoverage() ||
		!(Series{Query: q, Coverage: coverage, Samples: []Sample{}}).ValidCoverage() {
		t.Fatal("rejected partial coverage with sparse or empty observations")
	}
	for name, change := range map[string]func(*Series){
		"unknown":         func(s *Series) { s.Coverage = nil },
		"explicit empty":  func(s *Series) { s.Coverage = []Interval{} },
		"zero step":       func(s *Series) { s.Step = 0 },
		"before query":    func(s *Series) { s.Coverage[0].Start -= s.Step },
		"after query":     func(s *Series) { s.Coverage[1].End = 205 },
		"empty interval":  func(s *Series) { s.Coverage[0].End = s.Coverage[0].Start },
		"off grid start":  func(s *Series) { s.Coverage[1].Start++ },
		"off grid end":    func(s *Series) { s.Coverage[1].End++ },
		"partial tail":    func(s *Series) { s.Coverage[1].End = s.End },
		"reverse order":   func(s *Series) { slices.Reverse(s.Coverage) },
		"overlap":         func(s *Series) { s.Coverage[0].End += 2 * s.Step },
		"unmerged":        func(s *Series) { s.Coverage[0].End = s.Coverage[1].Start },
		"sample at start": func(s *Series) { s.Samples[0].Timestamp = s.Start },
		"sample between intervals": func(s *Series) {
			s.Samples[0].Timestamp = s.Coverage[1].Start
		},
		"sample after coverage": func(s *Series) { s.Samples[1].Timestamp = 190 },
		"sample off grid":       func(s *Series) { s.Samples[0].Timestamp-- },
		"sample out of order":   func(s *Series) { slices.Reverse(s.Samples) },
		"sample duplicate":      func(s *Series) { s.Samples[1] = s.Samples[0] },
		"negative rate":         func(s *Series) { s.Samples[0].Value = -1 },
		"nonfinite rate":        func(s *Series) { s.Samples[0].Value = math.Inf(1) },
		"NaN rate":              func(s *Series) { s.Samples[0].Value = math.NaN() },
	} {
		t.Run(name, func(t *testing.T) {
			series := Series{Query: q, Coverage: slices.Clone(coverage), Samples: slices.Clone(samples)}
			change(&series)
			if series.ValidCoverage() {
				t.Fatalf("invalid coverage accepted: %+v", series)
			}
		})
	}
}

func TestExplicitCoverageBoundsTheNumberOfIntervals(t *testing.T) {
	q := Query{Metric: RequestRate, Start: 100, End: 2200, Step: 15}
	var windows []Interval
	for i := range 65 {
		start := q.Start + 2*int64(i)*q.Step
		windows = append(windows, Interval{Start: start, End: start + q.Step})
	}
	if !(Series{Query: q, Coverage: windows[:64]}).ValidCoverage() || (Series{Query: q, Coverage: windows}).ValidCoverage() {
		t.Fatal("coverage limit differs from 64 intervals")
	}
}

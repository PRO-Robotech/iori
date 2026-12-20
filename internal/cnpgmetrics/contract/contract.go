// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the database metrics request and result shapes.
package contract

import (
	"math"
	"time"
)

const (
	DatabaseSizeBytes      = "cnpg_pg_database_size_bytes"
	TransactionsCommitted  = "cnpg_pg_stat_database_xact_commit"
	TransactionsRolledBack = "cnpg_pg_stat_database_xact_rollback"
	BlocksHit              = "cnpg_pg_stat_database_blks_hit"
	BlocksRead             = "cnpg_pg_stat_database_blks_read"
	TemporaryBytes         = "cnpg_pg_stat_database_temp_bytes"
	Deadlocks              = "cnpg_pg_stat_database_deadlocks"

	MaxWindow   = 24 * time.Hour
	MaxLookback = 7 * MaxWindow
	MaxSamples  = 4096
)

func Metrics() []string {
	return []string{DatabaseSizeBytes, TransactionsCommitted, TransactionsRolledBack, BlocksHit, BlocksRead, TemporaryBytes, Deadlocks}
}

// Query is an inclusive UTC range expressed in Unix milliseconds.
type Query struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

func (q Query) Valid(now time.Time) bool {
	return q.Start > 0 && q.Start >= now.Add(-MaxLookback).UnixMilli() && q.Start <= q.End &&
		q.End <= now.UnixMilli() && q.End-q.Start <= MaxWindow.Milliseconds()
}

type Sample struct {
	TimestampMillis int64   `json:"timestampMillis"`
	Value           float64 `json:"value"`
}

type Series struct {
	Metric  string   `json:"metric"`
	Samples []Sample `json:"samples"`
}

type Result struct {
	Query
	Series []Series `json:"series"`
}

// Valid checks the complete response on the caller's requested range.
func (r Result) Valid(q Query) bool {
	names := Metrics()
	if r.Query != q || q.Start <= 0 || q.End < q.Start || q.End-q.Start > MaxWindow.Milliseconds() || len(r.Series) != len(names) {
		return false
	}
	for i, row := range r.Series {
		if row.Metric != names[i] || row.Samples == nil || len(row.Samples) > MaxSamples {
			return false
		}
		var previous int64
		for _, sample := range row.Samples {
			if sample.TimestampMillis <= previous || sample.TimestampMillis < q.Start || sample.TimestampMillis > q.End ||
				sample.Value < 0 || math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) {
				return false
			}
			previous = sample.TimestampMillis
		}
	}
	return true
}

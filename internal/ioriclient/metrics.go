// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/gowebpki/jcs"
)

// ReadApplicationMetrics sends one scope-bound HTTP-only metrics query.
// The API owns the VictoriaMetrics selector and rechecks the environment.
func (c *Client) ReadApplicationMetrics(ctx context.Context, env string, q contract.Query) (contract.Series, ResponseMeta, error) {
	if !environmentID.MatchString(env) || !q.Valid(time.Now()) {
		return contract.Series{}, ResponseMeta{}, inputError("invalid Iori metrics environment, signal or time window")
	}
	params := url.Values{
		"metric": {q.Metric}, "start": {strconv.FormatInt(q.Start, 10)},
		"end": {strconv.FormatInt(q.End, 10)}, "step": {strconv.FormatInt(q.Step, 10)},
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+env+"/metrics", params, nil, "")
	if err != nil {
		return contract.Series{}, meta, err
	}
	series, err := decodeMetricSeries(raw, q)
	return series, meta, err
}

func decodeMetricSeries(raw []byte, want contract.Query) (contract.Series, error) {
	invalid := protocolError("invalid Iori metrics response")
	var doc map[string]json.RawMessage
	// Reject aliases, duplicates and unexpected fields before rendering any row.
	if len(raw) > 256<<10 {
		return contract.Series{}, invalid
	}
	if _, err := jcs.Transform(raw); err != nil || json.Unmarshal(raw, &doc) != nil || len(doc) != 5 {
		return contract.Series{}, invalid
	}
	var result contract.Series
	var samples []map[string]json.RawMessage
	if json.Unmarshal(doc["metric"], &result.Metric) != nil || json.Unmarshal(doc["start"], &result.Start) != nil ||
		json.Unmarshal(doc["end"], &result.End) != nil || json.Unmarshal(doc["step"], &result.Step) != nil || result.Query != want ||
		json.Unmarshal(doc["samples"], &samples) != nil || samples == nil || int64(len(samples)) > want.PointCount() {
		return contract.Series{}, invalid
	}
	result.Samples = make([]contract.Sample, 0, len(samples))
	var previous int64
	for _, pair := range samples {
		var sample contract.Sample
		if len(pair) != 2 || json.Unmarshal(pair["timestamp"], &sample.Timestamp) != nil || !want.Contains(sample.Timestamp, previous) ||
			bytes.Equal(pair["value"], []byte("null")) || json.Unmarshal(pair["value"], &sample.Value) != nil || sample.Value < 0 {
			return contract.Series{}, invalid
		}
		previous = sample.Timestamp
		result.Samples = append(result.Samples, sample)
	}
	return result, nil
}

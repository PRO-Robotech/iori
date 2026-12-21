// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/tls"
	"errors"
	"math"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	victoriaStatsPath = "/select/logsql/stats_query_range"
	requestCount      = "iori_requests"
	serverErrorCount  = "iori_http_5xx"
)

type victoriaLogsConfig struct {
	clusterID string
	resolve   observabilityhttp.TenantResolver
}

// NewVictoriaLogs derives application rates from redacted ingress logs on
// the installed VictoriaLogs HTTPS endpoint. Only the verified server CA
// is used by the transport.
func NewVictoriaLogs(queryURL, clusterID string, loadTLS func() (*tls.Config, error), resolve observabilityhttp.TenantResolver) (*Client, error) {
	if queryURL != observabilityhttp.VictoriaStatsURL || !jwsv1.ValidID(clusterID) || loadTLS == nil || resolve == nil {
		return nil, errors.New("VictoriaLogs application metrics requires the installed endpoint, cluster, TLS trust and tenant resolver")
	}
	transport, err := observabilityhttp.New(observabilityhttp.Config{
		URL: queryURL, PathSuffix: victoriaStatsPath, LoadTLS: loadTLS, ReplyType: "application/json", MaxReplyBytes: maxReply,
	})
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, victoria: &victoriaLogsConfig{clusterID: clusterID, resolve: resolve}}, nil
}

func (c *Client) readVictoriaLogs(ctx context.Context, address store.Address, query Query) ([]Sample, error) {
	if !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return nil, ErrUnavailable
	}
	tenant, found, err := c.victoria.resolve(ctx, address)
	if err != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if !found {
		return []Sample{}, nil
	}
	if tenant.AccountID == 0 || tenant.ProjectID == 0 {
		return nil, ErrUnavailable
	}
	end := query.End - (query.End-query.Start)%query.Step
	if end == query.Start {
		return []Sample{}, nil
	}
	form := victoriaLogsForm(c.victoria.clusterID, address, query, end)
	raw, err := c.transport.PostForm(ctx, form, &observabilityhttp.ApplicationTenant{Victoria: tenant})
	if err != nil {
		return nil, ErrUnavailable
	}
	return projectVictoriaLogs(raw, query, end)
}

func victoriaLogsForm(clusterID string, address store.Address, query Query, end int64) url.Values {
	// VictoriaLogs can extend start/end to bucket boundaries. Constrain the
	// raw input independently and align native buckets to the requested grid.
	startText := time.Unix(query.Start, 0).UTC().Format(time.RFC3339)
	endText := time.Unix(end, 0).UTC().Format(time.RFC3339)
	expression := "_time:[" + startText + ", " + endText + `) {source="envoy_access",cluster_id=` + strconv.Quote(clusterID) +
		",account_id=" + strconv.Quote(address.AccountID) + ",project_id=" + strconv.Quote(address.ProjectID) +
		",application_id=" + strconv.Quote(address.ApplicationID) + ",environment_id=" + strconv.Quote(address.EnvironmentID) +
		"} | stats count() as " + requestCount
	if query.Metric == HTTP5xxRate {
		expression += `, count() if (status:~"^5[0-9]{2}$") as ` + serverErrorCount
	}
	return url.Values{
		"query": {expression}, "start": {strconv.FormatInt(query.Start, 10)}, "end": {strconv.FormatInt(end, 10)},
		"step": {strconv.FormatInt(query.Step, 10) + "s"}, "offset": {strconv.FormatInt(-(query.Start%query.Step), 10) + "s"},
		"timeout": {"1s"}, "allow_partial_response": {"false"},
	}
}

func projectVictoriaLogs(raw []byte, query Query, end int64) ([]Sample, error) {
	maxSeries := 1
	if query.Metric == HTTP5xxRate {
		maxSeries = 2
	}
	series, err := decodeMatrix(raw, maxSeries)
	if err != nil {
		return nil, err
	}
	if len(series) == 0 {
		return []Sample{}, nil
	}
	if len(series) != maxSeries {
		return nil, ErrUnavailable
	}
	// VictoriaLogs reports the left edge. Validate that grid before
	// presenting each complete interval at its right edge.
	buckets := query
	buckets.End = end - 1
	var requests, failures []Sample
	for _, entry := range series {
		if entry.Metric == nil || len(*entry.Metric) != 1 {
			return nil, ErrUnavailable
		}
		values, err := projectValues(entry.Values, buckets)
		if err != nil || !wholeCounts(values) {
			return nil, ErrUnavailable
		}
		switch metric := (*entry.Metric)["__name__"]; {
		case metric == requestCount && requests == nil:
			requests = values
		case query.Metric == HTTP5xxRate && metric == serverErrorCount && failures == nil:
			failures = values
		default:
			return nil, ErrUnavailable
		}
	}
	if requests == nil || query.Metric == HTTP5xxRate && (failures == nil || len(failures) != len(requests)) {
		return nil, ErrUnavailable
	}
	samples := make([]Sample, 0, len(requests))
	for i, sample := range requests {
		count := sample.Value
		if query.Metric == HTTP5xxRate {
			if failures[i].Timestamp != sample.Timestamp || failures[i].Value > count {
				return nil, ErrUnavailable
			}
			count = failures[i].Value
		}
		if sample.Value > 0 {
			samples = append(samples, Sample{Timestamp: sample.Timestamp + query.Step, Value: count / float64(query.Step)})
		}
	}
	return samples, nil
}

func wholeCounts(samples []Sample) bool {
	const largestExactCount = 1<<53 - 1
	for _, sample := range samples {
		if sample.Value > largestExactCount || math.Trunc(sample.Value) != sample.Value {
			return false
		}
	}
	return true
}

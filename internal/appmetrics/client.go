// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	maxReply  = 128 << 10
	queryPath = "/api/v1/query_range"
)

var ErrUnavailable = errors.New("application metrics backend unavailable")

type Client struct {
	transport *observabilityhttp.Client
}

// New connects to an installed HTTPS query endpoint using a dedicated mTLS identity.
func New(queryRangeURL string, credentials *tls.Config) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryRangeURL, TLS: credentials})
}

// NewReloading refreshes the installed mTLS pair and trust for every connection.
func NewReloading(queryRangeURL string, loadTLS func() (*tls.Config, error)) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryRangeURL, LoadTLS: loadTLS})
}

func newClient(config observabilityhttp.Config) (*Client, error) {
	config.PathSuffix, config.ReplyType, config.MaxReplyBytes = queryPath, "application/json", maxReply
	transport, err := observabilityhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport}, nil
}

// Read performs one bounded range query and projects its single unlabeled aggregate.
func (c *Client) Read(ctx context.Context, address store.Address, query Query) ([]Sample, error) {
	if !observabilityhttp.ValidReadWindow(time.Now(), query.End, query.Valid) {
		return nil, ErrUnavailable
	}
	selectExpr, ok := expression(query, address)
	if !ok {
		return nil, ErrUnavailable
	}
	raw, err := c.transport.PostForm(ctx, queryForm(query, selectExpr), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	return project(raw, query)
}

func queryForm(query Query, expression string) url.Values {
	// VictoriaMetrics can round the requested bounds for its rollup cache.
	return url.Values{
		"query": {expression}, "start": {strconv.FormatInt(query.Start, 10)}, "end": {strconv.FormatInt(query.End, 10)},
		"step": {strconv.FormatInt(query.Step, 10)}, "nocache": {"1"},
	}
}

func project(raw []byte, query Query) ([]Sample, error) {
	var response struct {
		Status    string
		IsPartial bool
		Data      struct {
			ResultType string
			Result     *[]struct {
				Metric *map[string]string
				Values *[][]json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(raw, &response); err != nil || response.Status != "success" || response.IsPartial ||
		response.Data.ResultType != "matrix" || response.Data.Result == nil || len(*response.Data.Result) > 1 {
		return nil, ErrUnavailable
	}
	if len(*response.Data.Result) == 0 {
		return []Sample{}, nil
	}
	series := (*response.Data.Result)[0]
	if series.Metric == nil || len(*series.Metric) != 0 || series.Values == nil || int64(len(*series.Values)) > query.PointCount() {
		return nil, ErrUnavailable
	}
	samples := make([]Sample, 0, len(*series.Values))
	for _, pair := range *series.Values {
		if len(pair) != 2 {
			return nil, ErrUnavailable
		}
		timestamp, err := strconv.ParseInt(string(pair[0]), 10, 64)
		var previous int64
		if len(samples) > 0 {
			previous = samples[len(samples)-1].Timestamp
		}
		if err != nil || !query.Contains(timestamp, previous) {
			return nil, ErrUnavailable
		}
		var valueText string
		if err := json.Unmarshal(pair[1], &valueText); err != nil || valueText == "" {
			return nil, ErrUnavailable
		}
		value, err := strconv.ParseFloat(valueText, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return nil, ErrUnavailable
		}
		samples = append(samples, Sample{Timestamp: timestamp, Value: value})
	}
	return samples, nil
}

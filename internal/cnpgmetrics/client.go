// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cnpgmetrics

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
)

type Client struct {
	transport     *observabilityhttp.Client
	directCluster string
}

func NewReloading(queryURL string, loadTLS func() (*tls.Config, error)) (*Client, error) {
	return newClient(queryURL, loadTLS, "")
}

// NewDirect reads only the installed VictoriaMetrics export for the pinned cluster.
func NewDirect(queryURL string, loadTLS func() (*tls.Config, error), clusterID string) (*Client, error) {
	if queryURL != observabilityhttp.VictoriaExportURL || !jwsv1.ValidID(clusterID) {
		return nil, errors.New("direct CNPG metrics require the installed VictoriaMetrics export and cluster identity")
	}
	return newClient(queryURL, loadTLS, clusterID)
}

func newClient(queryURL string, loadTLS func() (*tls.Config, error), directCluster string) (*Client, error) {
	path := QueryPath
	if directCluster != "" {
		path = ExportPath
	}
	transport, err := observabilityhttp.New(observabilityhttp.Config{
		URL: queryURL, PathSuffix: path, LoadTLS: loadTLS, ReplyType: StreamType, MaxReplyBytes: MaxReplyBytes,
	})
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, directCluster: directCluster}, nil
}

// Read makes one private export request for all seven metrics. The caller
// supplies a fresh authorized ownership reader for the same database order.
func (c *Client) Read(ctx context.Context, q Query, observe func(context.Context) (Ownership, error)) (Result, error) {
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil || !q.Valid(time.Now()) || observe == nil {
		return Result{}, ErrUnavailable
	}
	first, err := observe(ctx)
	if err != nil {
		return Result{}, err
	}
	now := time.Now()
	if ctx.Err() != nil || !first.Valid(now) || c.directCluster != "" && first.ClusterID != c.directCluster {
		return Result{}, ErrOwnership
	}
	s := selection{Query: q, ClusterID: first.ClusterID, ClusterName: first.ClusterName, ClusterUID: first.ClusterUID,
		PodName: first.PodName, PodUID: first.PodUID}
	// Round the lower bound inward and the upper bound down. Sample timestamps
	// are milliseconds while ownership evidence may start between them.
	s.Start = max(q.Start, first.Since.Add(time.Millisecond-time.Nanosecond).UnixMilli())
	s.End = min(q.End, first.ObservedAt.UnixMilli())
	bounded, cancel := context.WithDeadline(ctx, first.FreshUntil)
	defer cancel()
	result := measureEmpty(q)
	if s.Start <= s.End {
		if !s.valid(now) {
			return Result{}, ErrOwnership
		}
		form := s.form()
		if c.directCluster != "" {
			var ok bool
			form, ok = VictoriaForm(form, c.directCluster, now)
			if !ok {
				return Result{}, ErrOwnership
			}
		}
		raw, err := c.transport.PostForm(bounded, form, nil)
		if err != nil {
			return Result{}, ErrUnavailable
		}
		result, err = readSamples(raw, s, q)
		if err != nil {
			return Result{}, err
		}
	}
	last, err := observe(bounded)
	if err != nil {
		return Result{}, err
	}
	now = time.Now()
	if bounded.Err() != nil || !first.Valid(now) || !last.Valid(now) || !last.ObservedAt.After(first.ObservedAt) ||
		first.ClusterID != last.ClusterID || first.ClusterName != last.ClusterName || first.ClusterUID != last.ClusterUID ||
		first.DatabaseUID != last.DatabaseUID || first.PodName != last.PodName || first.PodUID != last.PodUID ||
		!first.Since.Equal(last.Since) {
		return Result{}, ErrOwnership
	}
	return result, nil
}

func measureEmpty(q Query) Result {
	result := Result{Query: q}
	for _, metric := range contract.Metrics() {
		result.Series = append(result.Series, Series{Metric: metric, Samples: []Sample{}})
	}
	return result
}

func readSamples(raw []byte, s selection, q Query) (Result, error) {
	// Victoria's JSON Lines export terminates every row, including the last.
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return Result{}, ErrUnavailable
	}
	type points struct {
		labels map[string]string
		values map[int64]float64
	}
	result := measureEmpty(q)
	series := make(map[string]*points, len(result.Series))
	for _, metric := range result.Series {
		series[metric.Metric] = &points{values: make(map[int64]float64)}
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), MaxReplyBytes)
	for scanner.Scan() {
		var row struct {
			Labels     map[string]string `json:"metric"`
			Timestamps []int64           `json:"timestamps"`
			Values     []*float64        `json:"values"`
		}
		// The exporter may split one series across lines. Reject ambiguous
		// labels and duplicate fields before they can replace a scope check.
		canonical, err := jcs.Transform(scanner.Bytes())
		if err != nil || !jwsv1.DecodeCanonical(canonical, &row) || len(row.Timestamps) == 0 ||
			len(row.Timestamps) != len(row.Values) || len(row.Timestamps) > contract.MaxSamples {
			return Result{}, ErrUnavailable
		}
		labels := row.Labels
		p := series[labels["__name__"]]
		if p == nil || labels["cluster_id"] != s.ClusterID || labels["cnpg_cluster"] != s.ClusterName ||
			labels["cnpg_cluster_uid"] != s.ClusterUID || labels["namespace"] != namespace ||
			labels["pod"] != s.PodName || labels["pod_uid"] != s.PodUID || labels["cnpg_role"] != "primary" ||
			labels["container"] != "postgres" || labels["datname"] != database || p.labels != nil && !maps.Equal(p.labels, labels) {
			return Result{}, ErrOwnership
		}
		p.labels = labels
		for i, ts := range row.Timestamps {
			value := row.Values[i]
			if ts < s.Start || ts > s.End || value == nil || *value < 0 || math.IsNaN(*value) || math.IsInf(*value, 0) {
				return Result{}, ErrUnavailable
			}
			if known, exists := p.values[ts]; exists && known != *value {
				return Result{}, ErrUnavailable
			}
			p.values[ts] = *value
			if len(p.values) > contract.MaxSamples {
				return Result{}, ErrUnavailable
			}
		}
	}
	if scanner.Err() != nil {
		return Result{}, ErrUnavailable
	}
	for i := range result.Series {
		for ts, value := range series[result.Series[i].Metric].values {
			result.Series[i].Samples = append(result.Series[i].Samples, Sample{TimestampMillis: ts, Value: value})
		}
		slices.SortFunc(result.Series[i].Samples, func(a, b Sample) int {
			return cmp.Compare(a.TimestampMillis, b.TimestampMillis)
		})
	}
	if !result.Valid(q) {
		return Result{}, ErrUnavailable
	}
	return result, nil
}

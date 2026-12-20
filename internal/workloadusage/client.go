// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

var ErrUnavailable = errors.New("workload usage source unavailable")

type Client struct {
	transport *observabilityhttp.Client
	source    Source
}

func New(queryURL string, loadTLS func() (*tls.Config, error)) (*Client, error) {
	return NewWithSource(queryURL, loadTLS, SourceCgroup)
}

func NewWithSource(queryURL string, loadTLS func() (*tls.Config, error), source Source) (*Client, error) {
	if !source.valid() {
		return nil, errors.New("invalid workload usage source")
	}
	transport, err := observabilityhttp.New(observabilityhttp.Config{
		URL: queryURL, PathSuffix: QueryPath, LoadTLS: loadTLS, ReplyType: StreamType, MaxReplyBytes: MaxReplyBytes,
	})
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport, source: source}, nil
}

// PodMeasurement covers the interval between two real counter samples and
// pairs the ending counter sample with its contemporaneous working set.
type PodMeasurement struct {
	CPUMillicores float64
	MemoryBytes   uint64
	From, Through time.Time
}

func (c *Client) Read(ctx context.Context, q Selection) (map[string]PodMeasurement, error) {
	q.source = c.source
	if !q.Valid(time.Now()) {
		return nil, ErrUnavailable
	}
	raw, err := c.transport.PostForm(ctx, q.form(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if c.source == SourceCADvisor {
		return readCADvisorSamples(raw, q)
	}
	return readSamples(raw, q)
}

type exportSeries struct {
	Metric     map[string]string `json:"metric"`
	Timestamps []int64           `json:"timestamps"`
	Values     []*float64        `json:"values"`
}

func (s *exportSeries) decode(raw []byte, cluster string) bool {
	return json.Unmarshal(raw, s) == nil && s.Metric["cluster_id"] == cluster &&
		len(s.Timestamps) > 0 && len(s.Timestamps) == len(s.Values)
}

type samples struct {
	collector string
	inode     string
	ambiguous bool
	cpu       map[int64]float64
	memory    map[int64]float64
}

func readSamples(raw []byte, q Selection) (map[string]PodMeasurement, error) {
	selected := make(map[string]*samples, len(q.PodUIDs))
	for _, uid := range q.PodUIDs {
		selected[uid] = new(samples)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		var series exportSeries
		if !series.decode(scanner.Bytes(), q.ClusterID) || len(series.Metric) != 5 ||
			!contract.ValidPodUID(series.Metric["collector_uid"]) {
			return nil, ErrUnavailable
		}
		pod := selected[series.Metric["pod_uid"]]
		if pod == nil {
			return nil, ErrUnavailable
		}
		collector := series.Metric["collector_uid"]
		inode := series.Metric["cgroup_inode"]
		if number, err := strconv.ParseUint(inode, 10, 64); err != nil || number == 0 || strconv.FormatUint(number, 10) != inode {
			return nil, ErrUnavailable
		}
		if pod.collector != "" && (collector != pod.collector || inode != pod.inode) {
			pod.ambiguous = true
		}
		pod.collector, pod.inode = collector, inode
		var metric *map[int64]float64
		switch series.Metric["__name__"] {
		case CPUCounter:
			metric = &pod.cpu
		case Memory:
			metric = &pod.memory
		default:
			return nil, ErrUnavailable
		}
		if *metric == nil {
			*metric = make(map[int64]float64)
		}
		for i, at := range series.Timestamps {
			if series.Values[i] == nil {
				return nil, ErrUnavailable
			}
			value := *series.Values[i]
			if at < q.Start.UnixMilli() || at > q.End.UnixMilli() || value < 0 ||
				value >= 1<<53 || math.Trunc(value) != value {
				return nil, ErrUnavailable
			}
			if previous, duplicate := (*metric)[at]; duplicate && previous != value {
				pod.ambiguous = true
			}
			(*metric)[at] = value
		}
	}
	if scanner.Err() != nil {
		return nil, ErrUnavailable
	}
	result := make(map[string]PodMeasurement, len(selected))
	for uid, pod := range selected {
		if measurement, ok := pod.measurement(q.End); ok {
			result[uid] = measurement
		}
	}
	return result, nil
}

func (pod *samples) measurement(end time.Time) (PodMeasurement, bool) {
	if pod.ambiguous || len(pod.cpu) < 2 {
		return PodMeasurement{}, false
	}
	times := make([]int64, 0, len(pod.cpu))
	for time := range pod.cpu {
		times = append(times, time)
	}
	slices.Sort(times)
	last, prev := times[len(times)-1], times[len(times)-2]
	gap := last - prev
	memory, found := pod.memory[last]
	elapsed := end.Sub(time.UnixMilli(last))
	cpu := pod.cpu[last] - pod.cpu[prev]
	if !found || elapsed > 25*time.Second || gap < 5000 || gap > 25000 || cpu < 0 {
		return PodMeasurement{}, false
	}
	return PodMeasurement{
		CPUMillicores: cpu / float64(gap), MemoryBytes: uint64(memory),
		From: time.UnixMilli(prev).UTC(), Through: time.UnixMilli(last).UTC(),
	}, true
}

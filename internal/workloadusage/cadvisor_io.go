// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"bufio"
	"bytes"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
)

const (
	cadvisorDiskRead     = "iori_cadvisor_pod_fs_reads_bytes_total"
	cadvisorDiskWrite    = "iori_cadvisor_pod_fs_writes_bytes_total"
	cadvisorNetworkRx    = "iori_cadvisor_pod_network_receive_bytes_total"
	cadvisorNetworkTx    = "iori_cadvisor_pod_network_transmit_bytes_total"
	cadvisorSandboxStart = "iori_cadvisor_pod_network_sandbox_start_time_seconds"
)

var (
	cadvisorDevice  = regexp.MustCompile(`^(/dev/)?[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$`)
	cadvisorSandbox = regexp.MustCompile(`^cri-containerd-[0-9a-f]{64}\.scope$`)
)

type cadvisorIO struct{ block, network cadvisorIOCounters }

type cadvisorIOCounters struct {
	identity string
	invalid  bool
	first    map[int64]float64
	second   map[int64]float64
	start    map[int64]float64
}

func readCADvisorIO(raw []byte, q Selection, points map[string]PodMeasurement) error {
	observations := make(map[string]*cadvisorIO, len(points))
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		var series exportSeries
		if !series.decode(scanner.Bytes(), q.ClusterID) {
			return ErrUnavailable
		}
		labels := series.Metric
		uid := labels["pod_uid"]
		if _, selected := slices.BinarySearch(q.PodUIDs, uid); !selected {
			return ErrUnavailable
		}
		point, measured := points[uid]
		if !measured {
			continue
		}
		if observations[uid] == nil {
			observations[uid] = new(cadvisorIO)
		}
		if !observations[uid].accept(q, point.cadvisor, series) {
			return ErrUnavailable
		}
	}
	if scanner.Err() != nil {
		return ErrUnavailable
	}
	for uid, sample := range observations {
		point := points[uid]
		sample.measure(&point)
		points[uid] = point
	}
	return nil
}

func (io *cadvisorIO) accept(q Selection, origin cadvisorIdentity, series exportSeries) bool {
	labels := series.Metric
	sameNode := labels["node_name"] == origin.node && labels["kubelet_endpoint"] == origin.endpoint
	switch labels["__name__"] {
	case cadvisorDiskRead, cadvisorDiskWrite:
		device := labels["device"]
		if !sameNode || len(labels) != 7 || labels["id"] != origin.cgroup || !cadvisorDevice.MatchString(device) {
			io.block.invalid = true
			return true
		}
		values := &io.block.first
		if labels["__name__"] == cadvisorDiskWrite {
			values = &io.block.second
		}
		io.block.add(q, device, values, series)
	case cadvisorNetworkRx, cadvisorNetworkTx, cadvisorSandboxStart:
		leaf, inside := strings.CutPrefix(labels["id"], origin.cgroup+"/")
		validLabels := len(labels) == 7 && labels["interface"] == "eth0"
		if labels["__name__"] == cadvisorSandboxStart {
			validLabels = len(labels) == 6
		}
		if !sameNode || !inside || !cadvisorSandbox.MatchString(leaf) || !validLabels {
			io.network.invalid = true
			return true
		}
		values := &io.network.first
		switch labels["__name__"] {
		case cadvisorNetworkTx:
			values = &io.network.second
		case cadvisorSandboxStart:
			values = &io.network.start
		}
		io.network.add(q, leaf, values, series)
	default:
		return false
	}
	return true
}

func (c *cadvisorIOCounters) add(q Selection, identity string, samples *map[int64]float64, series exportSeries) {
	if c.invalid || c.identity != "" && c.identity != identity {
		c.invalid = true
		return
	}
	c.identity = identity
	if *samples == nil {
		*samples = make(map[int64]float64, len(series.Timestamps))
	}
	for i, at := range series.Timestamps {
		value := series.Values[i]
		if value == nil || at < q.Start.UnixMilli() || at > q.End.UnixMilli() ||
			*value < 0 || *value >= 1<<53 || math.Trunc(*value) != *value ||
			samples == &c.start && (*value < 1 || *value > float64(at/1000)) {
			c.invalid = true
			return
		}
		if previous, found := (*samples)[at]; found && previous != *value {
			c.invalid = true
			return
		}
		(*samples)[at] = *value
	}
}

func (io *cadvisorIO) measure(point *PodMeasurement) {
	// Start times have one-second precision. An incarnation that began in
	// the first sample's second cannot rule out replacement in that second.
	if point.cadvisorStart < 1 || point.cadvisorStart >= float64(point.From.Unix()) {
		return
	}
	first, last := point.From.UnixMilli(), point.Through.UnixMilli()
	if read, write, valid := io.block.rates(first, last); valid {
		point.BlockIO = &BlockIORates{Read: read, Write: write}
	}
	start := io.network.start[first]
	if start < point.cadvisorStart || start >= float64(point.From.Unix()) || io.network.start[last] != start {
		return
	}
	for _, marker := range io.network.start {
		if marker != start {
			return
		}
	}
	if rx, tx, valid := io.network.rates(first, last); valid {
		point.Network = &NetworkRates{Receive: rx, Transmit: tx}
	}
}

func (c *cadvisorIOCounters) rates(first, last int64) (float64, float64, bool) {
	if c.invalid || last <= first {
		return 0, 0, false
	}
	in, inOK := counterDelta(c.first, first, last)
	out, outOK := counterDelta(c.second, first, last)
	seconds := float64(last-first) / 1000
	return in / seconds, out / seconds, inOK && outOK
}

func counterDelta(samples map[int64]float64, first, last int64) (float64, bool) {
	start, startOK := samples[first]
	end, endOK := samples[last]
	if !startOK || !endOK {
		return 0, false
	}
	var previous float64
	for _, timestamp := range slices.Sorted(maps.Keys(samples)) {
		if samples[timestamp] < previous {
			return 0, false
		}
		previous = samples[timestamp]
	}
	return end - start, true
}

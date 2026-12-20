// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"bufio"
	"bytes"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	cadvisorCPU    = "iori_cadvisor_pod_cpu_usage_seconds_total"
	cadvisorMemory = "iori_cadvisor_pod_memory_working_set_bytes"
	cadvisorStart  = "iori_cadvisor_pod_start_time_seconds"
)

var nodeName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)

type cadvisorIdentity struct{ node, endpoint, cgroup string }

type cadvisorSamples struct {
	cadvisorIdentity
	ambiguous          bool
	cpu, memory, start map[int64]float64
}

func readCADvisorSamples(raw []byte, q Selection) (map[string]PodMeasurement, error) {
	selected := make(map[string]*cadvisorSamples, len(q.PodUIDs))
	for _, uid := range q.PodUIDs {
		selected[uid] = new(cadvisorSamples)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		var series exportSeries
		if !series.decode(scanner.Bytes(), q.ClusterID) || len(series.Metric) != 6 {
			return nil, ErrUnavailable
		}
		uid := series.Metric["pod_uid"]
		pod := selected[uid]
		identity := cadvisorIdentity{node: series.Metric["node_name"], endpoint: series.Metric["kubelet_endpoint"], cgroup: series.Metric["id"]}
		if pod == nil || !identity.valid(uid) || !pod.accept(identity, series, q) {
			return nil, ErrUnavailable
		}
	}
	if scanner.Err() != nil {
		return nil, ErrUnavailable
	}
	result := make(map[string]PodMeasurement, len(selected))
	for uid, pod := range selected {
		if observed, ok := pod.measurement(q.End); ok {
			result[uid] = observed
		}
	}
	return result, nil
}

func (source cadvisorIdentity) valid(uid string) bool {
	endpoint, err := netip.ParseAddrPort(source.endpoint)
	if err != nil || endpoint.Port() != 10250 || endpoint.Addr().Zone() != "" || len(source.node) > 253 || !nodeName.MatchString(source.node) {
		return false
	}
	sliceUID := strings.ReplaceAll(uid, "-", "_")
	switch source.cgroup {
	case "/kubepods/pod" + uid, "/kubepods/burstable/pod" + uid, "/kubepods/besteffort/pod" + uid,
		"/kubepods.slice/kubepods-pod" + sliceUID + ".slice",
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + sliceUID + ".slice",
		"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + sliceUID + ".slice",
		"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod" + sliceUID + ".slice",
		"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod" + sliceUID + ".slice",
		"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod" + sliceUID + ".slice":
		return true
	}
	return false
}

func (pod *cadvisorSamples) accept(identity cadvisorIdentity, series exportSeries, q Selection) bool {
	if pod.node != "" && pod.cadvisorIdentity != identity {
		pod.ambiguous = true
	}
	pod.cadvisorIdentity = identity
	var metric *map[int64]float64
	switch series.Metric["__name__"] {
	case cadvisorCPU:
		metric = &pod.cpu
	case cadvisorMemory:
		metric = &pod.memory
	case cadvisorStart:
		metric = &pod.start
	default:
		return false
	}
	if *metric == nil {
		*metric = make(map[int64]float64)
	}
	for i, at := range series.Timestamps {
		if series.Values[i] == nil || at < q.Start.UnixMilli() || at > q.End.UnixMilli() {
			return false
		}
		value := *series.Values[i]
		if value < 0 || value >= 1<<53 || (metric != &pod.cpu && math.Trunc(value) != value) ||
			(metric == &pod.start && (value < 1 || value > float64(at/1000))) {
			return false
		}
		if previous, exists := (*metric)[at]; exists && previous != value {
			pod.ambiguous = true
		}
		(*metric)[at] = value
	}
	return true
}

func (pod *cadvisorSamples) measurement(end time.Time) (PodMeasurement, bool) {
	if pod.ambiguous || len(pod.cpu) < 2 {
		return PodMeasurement{}, false
	}
	times := make([]int64, 0, len(pod.cpu))
	for at := range pod.cpu {
		times = append(times, at)
	}
	slices.Sort(times)
	last, previous := times[len(times)-1], times[len(times)-2]
	gap := last - previous
	start, memory := pod.start[last], pod.memory[last]
	if _, ok := pod.memory[last]; !ok || start == 0 || pod.start[previous] != start ||
		end.Sub(time.UnixMilli(last)) > 25*time.Second || gap < 5000 || gap > 25000 {
		return PodMeasurement{}, false
	}
	for _, stamp := range pod.start {
		if stamp != start {
			return PodMeasurement{}, false
		}
	}
	for i := 1; i < len(times); i++ {
		if pod.cpu[times[i]] < pod.cpu[times[i-1]] {
			return PodMeasurement{}, false
		}
	}
	return PodMeasurement{
		CPUMillicores: (pod.cpu[last] - pod.cpu[previous]) * 1e6 / float64(gap), MemoryBytes: uint64(memory),
		From: time.UnixMilli(previous).UTC(), Through: time.UnixMilli(last).UTC(),
		cadvisor: pod.cadvisorIdentity, cadvisorStart: start,
	}, true
}

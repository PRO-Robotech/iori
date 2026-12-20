// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	uidA      = "12345678-abcd-4234-abcd-123456789abc"
	uidB      = "12345678-abcd-4234-abcd-123456789abd"
	collector = "12345678-abcd-4234-abcd-123456789abe"
)

func TestRawUsageNeverUsesSyntheticOrForeignSamples(t *testing.T) {
	now := time.UnixMilli(1_797_700_000_000).UTC()
	query := Selection{ClusterID: "test-cluster", PodUIDs: []string{uidA, uidB}, Start: now.Add(-30 * time.Second), End: now}
	last, first := now.Add(-5*time.Second), now.Add(-15*time.Second)
	series := func(kind, pod, writer, inode, values, times string) string {
		return fmt.Sprintf(`{"metric":{"__name__":%q,"cluster_id":"test-cluster","pod_uid":%q,"collector_uid":%q,"cgroup_inode":%q},"values":[%s],"timestamps":[%s]}`+"\n",
			kind, pod, writer, inode, values, times)
	}
	cpu := series(CPUCounter, uidA, collector, "17", "100000,1300000", fmt.Sprintf("%d,%d", first.UnixMilli(), last.UnixMilli()))
	memory := series(Memory, uidA, collector, "17", "0", fmt.Sprint(last.UnixMilli()))
	result, err := readSamples([]byte(cpu+memory), query)
	sample := result[uidA]
	if err != nil || len(result) != 1 || sample.CPUMillicores != 120 || sample.MemoryBytes != 0 ||
		!sample.From.Equal(first) || !sample.Through.Equal(last) {
		t.Fatalf("raw counter delta and measured zero did not survive: %+v, %v", result, err)
	}
	for _, bad := range []string{
		cpu + strings.Replace(memory, `"values":[0]`, `"values":[null]`, 1),
		cpu + series(Memory, uidB, collector, "18", "64", fmt.Sprint(now.Add(time.Second).UnixMilli())),
		cpu + strings.Replace(memory, uidA, collector, 1),
	} {
		if _, err := readSamples([]byte(bad), query); err == nil {
			t.Fatal("accepted a null, out-of-window or foreign sample")
		}
	}
	for _, incomplete := range []string{
		cpu,
		cpu + strings.Replace(memory, `"17"`, `"18"`, 1),
		strings.Replace(cpu, "100000,1300000", "100000,90000", 1) + memory,
	} {
		result, err := readSamples([]byte(incomplete), query)
		if err != nil || len(result) != 0 {
			t.Fatalf("incomplete or discontinuous counter produced data: %v, %v", result, err)
		}
	}
}

func TestOnlyTypedRequestsReachVictoriaExport(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	q := Selection{ClusterID: "test-cluster", PodUIDs: []string{uidA, uidB}, Start: now.Add(-45 * time.Second), End: now}
	form := q.form()
	backend, ok := VictoriaForm(form, q.ClusterID, now)
	if !ok || len(backend) != 3 || !strings.Contains(backend.Get("match[]"), uidA+"|"+uidB) ||
		!strings.Contains(backend.Get("match[]"), `cluster_id="test-cluster"`) || backend.Get("end") != now.Format(time.RFC3339Nano) {
		t.Fatal("wrong typed Victoria export")
	}
	if _, ok := VictoriaForm(form, "foreign-cluster", now); ok {
		t.Fatal("accepted another installation")
	}
	if _, ok := VictoriaForm(form, q.ClusterID, q.Start.Add(120*time.Second)); ok {
		t.Fatal("accepted an expired earlier ownership proof")
	}
	form.Set("match[]", `{__name__!=""}`)
	if _, ok := VictoriaForm(form, q.ClusterID, now); ok {
		t.Fatal("accepted a caller-provided Victoria expression")
	}
}

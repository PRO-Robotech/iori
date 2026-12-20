// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCADvisorUsesOnlySamePodCgroupAndLifetime(t *testing.T) {
	now := time.Unix(1_797_700_000, 0).UTC()
	q := Selection{ClusterID: "test-cluster", PodUIDs: []string{uidA}, Start: now.Add(-40 * time.Second), End: now, source: SourceCADvisor}
	first, last := now.Add(-15*time.Second), now.Add(-5*time.Second)
	observedAt := fmt.Sprintf("%d,%d", first.UnixMilli(), last.UnixMilli())
	cgroup := "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod" +
		strings.ReplaceAll(uidA, "-", "_") + ".slice"
	series := func(kind, values, times string) string {
		return fmt.Sprintf(`{"metric":{"__name__":%q,"cluster_id":"test-cluster","pod_uid":%q,"node_name":"node-a","kubelet_endpoint":"127.0.0.2:10250","id":%q},"values":[%s],"timestamps":[%s]}`+"\n",
			kind, uidA, cgroup, values, times)
	}
	cpu := series(cadvisorCPU, "0.125,0.375", observedAt)
	memory := series(cadvisorMemory, "2048", fmt.Sprint(last.UnixMilli()))
	start := series(cadvisorStart, "1797699800,1797699800", observedAt)
	got, err := readCADvisorSamples([]byte(cpu+memory+start), q)
	sample := got[uidA]
	if err != nil || len(got) != 1 || sample.CPUMillicores != 25 || sample.MemoryBytes != 2048 ||
		!sample.From.Equal(first) || !sample.Through.Equal(last) {
		t.Fatalf("native seconds, working set and window = %+v, %v", got, err)
	}
	for name, input := range map[string]string{
		"lifetime changed": cpu + memory + strings.Replace(start, "1797699800,1797699800", "1797699800,1797699801", 1),
		"lifetime missing": cpu + memory,
		"node changed":     cpu + strings.Replace(memory, "node-a", "node-b", 1) + start,
		"address changed":  cpu + strings.Replace(memory, "127.0.0.2", "127.0.0.3", 1) + start,
		"counter reset":    strings.Replace(cpu, "0.125,0.375", "0.125,0.025", 1) + memory + start,
		"memory stale":     cpu + strings.Replace(memory, fmt.Sprint(last.UnixMilli()), fmt.Sprint(first.UnixMilli()), 1) + start,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := readCADvisorSamples([]byte(input), q); err != nil || len(got) != 0 {
				t.Fatalf("a discontinuous Pod returned a measurement: %+v, %v", got, err)
			}
		})
	}
	for name, input := range map[string]string{
		"foreign root":     strings.Replace(cpu, "/kubelet.slice/", "/another.slice/", 1),
		"mismatched QoS":   strings.Replace(cpu, "kubelet-kubepods-burstable-pod", "kubelet-kubepods-besteffort-pod", 1),
		"child container":  strings.Replace(cpu, cgroup, cgroup+"/cri-containerd-abc.scope", 1),
		"foreign cluster":  strings.Replace(cpu, "test-cluster", "other-cluster", 1),
		"foreign Pod UID":  strings.Replace(cpu, uidA, uidB, 1),
		"foreign source":   strings.Replace(cpu, cadvisorCPU, CPUCounter, 1),
		"fractional bytes": cpu + strings.Replace(memory, "2048", "2.5", 1) + start,
		"invalid address":  strings.Replace(cpu, "127.0.0.2:10250", "127.0.0.2:8080", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readCADvisorSamples([]byte(input), q); err != ErrUnavailable {
				t.Fatalf("invalid cAdvisor response = %v", err)
			}
		})
	}
}

func TestCADvisorRequestHasOnlyFixedNativeExportSelectors(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	q := Selection{ClusterID: "test-cluster", PodUIDs: []string{uidA}, Start: now.Add(-40 * time.Second), End: now, source: SourceCADvisor}
	form := q.form()
	got, ok := VictoriaForm(form, q.ClusterID, now)
	want := `{__name__=~"` + cadvisorCPU + "|" + cadvisorMemory + "|" + cadvisorStart + `",cluster_id="test-cluster",pod_uid=~"` + uidA + `"}`
	if !ok || got.Get("match[]") != want || len(got) != 3 {
		t.Fatalf("unexpected native export query: %s", got.Encode())
	}
	q.IncludeIO = true
	ioForm := q.form()
	got, ok = VictoriaForm(ioForm, q.ClusterID, now)
	want = `{__name__=~"` + cadvisorDiskRead + "|" + cadvisorDiskWrite + "|" + cadvisorNetworkRx + "|" + cadvisorNetworkTx + "|" + cadvisorSandboxStart + `",cluster_id="test-cluster",pod_uid=~"` + uidA + `"}`
	if !ok || got.Get("match[]") != want || len(got) != 3 {
		t.Fatalf("unexpected I/O export query: %s", got.Encode())
	}
	ioForm.Del("source")
	if _, ok := VictoriaForm(ioForm, q.ClusterID, now); ok {
		t.Fatal("legacy source accepted an I/O export")
	}
	form.Set("source", `cadvisor"}{__name__!=""}`)
	if _, ok := VictoriaForm(form, q.ClusterID, now); ok {
		t.Fatal("source field changed the fixed export selector")
	}
}

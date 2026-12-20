// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadusage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCADvisorIOUsesExactCounterPairsFromTheCPUSampleWindow(t *testing.T) {
	now := time.Unix(1_797_700_000, 0).UTC()
	from, through := now.Add(-20*time.Second), now.Add(-10*time.Second)
	q := Selection{ClusterID: "test-cluster", PodUIDs: []string{uidA}, Start: now.Add(-30 * time.Second), End: now, source: SourceCADvisor}
	root := "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod" + strings.ReplaceAll(uidA, "-", "_") + ".slice"
	sandbox := root + "/cri-containerd-" + strings.Repeat("a", 64) + ".scope"
	times := fmt.Sprintf("%d,%d", from.UnixMilli(), through.UnixMilli())
	series := func(name, path, extra, values string) string {
		return fmt.Sprintf(`{"metric":{"__name__":%q,"cluster_id":"test-cluster","pod_uid":%q,"node_name":"node-a","kubelet_endpoint":"127.0.0.2:10250","id":%q%s},"values":[%s],"timestamps":[%s]}`+"\n",
			name, uidA, path, extra, values, times)
	}
	rootStart := series(cadvisorStart, root, "", "1797699900,1797699900")
	core := series(cadvisorCPU, root, "", "0.125,0.375") + series(cadvisorMemory, root, "", "4096,4096") + rootStart
	diskRead := series(cadvisorDiskRead, root, `,"device":"/dev/vda"`, "40,120")
	diskWrite := series(cadvisorDiskWrite, root, `,"device":"/dev/vda"`, "320,320")
	rx := series(cadvisorNetworkRx, sandbox, `,"interface":"eth0"`, "100,150")
	tx := series(cadvisorNetworkTx, sandbox, `,"interface":"eth0"`, "200,270")
	start := series(cadvisorSandboxStart, sandbox, "", "1797699901,1797699901")
	disk, network := diskRead+diskWrite, rx+tx+start

	for _, test := range []struct {
		name, core, disk, network string
		wantDisk, wantNetwork     bool
	}{
		{"whole pairs, including measured zero", core, disk, network, true, true},
		{"older backend", core, "", "", false, false},
		{"partial disk", core, diskRead, network, false, true},
		{"multiple devices", core, disk + strings.ReplaceAll(diskRead, "vda", "vdb"), network, false, true},
		{"disk counter reset", core, strings.Replace(disk, "40,120", "120,40", 1), network, false, true},
		{"conflicting duplicate", core, disk + strings.Replace(diskRead, "40,120", "40,140", 1), network, false, true},
		{"disk on another root", core, strings.Replace(disk, root, root+"/unexpected.scope", 1), network, false, true},
		{"fractional bytes", core, strings.Replace(disk, "40,120", "40,120.5", 1), network, false, true},
		{"disk outside the CPU window", core, strings.Replace(disk, fmt.Sprint(through.UnixMilli()), fmt.Sprint(through.Add(time.Second).UnixMilli()), 1), network, false, true},
		{"partial network", core, disk, rx + start, true, false},
		{"moved network start", core, disk, rx + tx + strings.Replace(start, "1797699901,1797699901", "1797699901,1797699902", 1), true, false},
		{"network counter reset", core, disk, strings.Replace(network, "100,150", "150,100", 1), true, false},
		{"multiple sandboxes", core, disk, network + strings.Replace(rx, strings.Repeat("a", 64), strings.Repeat("b", 64), 1), true, false},
		{"foreign node", core, disk, strings.Replace(network, "node-a", "node-b", 1), true, false},
		{"secondary interface", core, disk, strings.Replace(network, "eth0", "net1", 1), true, false},
		{"marker extra interface", core, disk, rx + tx + series(cadvisorSandboxStart, sandbox, `,"interface":"eth0"`, "1797699901,1797699901"), true, false},
		{"ambiguous birth second", strings.ReplaceAll(core, "1797699900", fmt.Sprint(from.Unix())), disk, network, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			points, err := readCADvisorSamples([]byte(test.core), q)
			if err != nil || len(points) != 1 {
				t.Fatalf("required CPU and memory: %+v, %v", points, err)
			}
			if err := readCADvisorIO([]byte(test.disk+test.network), q, points); err != nil {
				t.Fatal(err)
			}
			point := points[uidA]
			if test.wantDisk != (point.BlockIO != nil) || test.wantNetwork != (point.Network != nil) {
				t.Fatalf("disk: %+v, network: %+v", point.BlockIO, point.Network)
			}
			if point.BlockIO != nil && *point.BlockIO != (BlockIORates{Read: 8, Write: 0}) {
				t.Fatalf("block rates: %+v", point.BlockIO)
			}
			if point.Network != nil && *point.Network != (NetworkRates{Receive: 5, Transmit: 7}) {
				t.Fatalf("network rates: %+v", point.Network)
			}
		})
	}
	points, err := readCADvisorSamples([]byte(core), q)
	if err != nil {
		t.Fatal(err)
	}
	foreign := strings.Replace(disk, uidA, uidB, 1)
	if err := readCADvisorIO([]byte(foreign), q, points); err != ErrUnavailable {
		t.Fatalf("foreign Pod export was accepted: %v", err)
	}
}

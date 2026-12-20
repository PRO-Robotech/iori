// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const (
	cgroupMount    = "/var/run/iori/cgroups"
	sampleInterval = 10 * time.Second
	maxNodePods    = 1024
	maxStatBytes   = 8 << 10
)

type podCgroup struct{ parent, prefix, suffix string }

var podCgroups = []podCgroup{
	{"kubepods.slice", "kubepods-pod", ".slice"},
	{"kubepods.slice/kubepods-burstable.slice", "kubepods-burstable-pod", ".slice"},
	{"kubepods.slice/kubepods-besteffort.slice", "kubepods-besteffort-pod", ".slice"},
	{"kubepods", "pod", ""},
	{"kubepods/burstable", "pod", ""},
	{"kubepods/besteffort", "pod", ""},
}

func (c podCgroup) uid(name string) string {
	uid, ok := strings.CutPrefix(name, c.prefix)
	if !ok || !strings.HasSuffix(uid, c.suffix) {
		return ""
	}
	uid = strings.TrimSuffix(uid, c.suffix)
	if c.suffix == ".slice" {
		uid = strings.ReplaceAll(uid, "_", "-")
	}
	if !contract.ValidPodUID(uid) {
		return ""
	}
	return uid
}

func openCgroupMount() (*os.Root, error) {
	root, err := os.OpenRoot(cgroupMount)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err == nil {
		var kind unix.Statfs_t
		err = unix.Fstatfs(int(dir.Fd()), &kind)
		_ = dir.Close()
		if err == nil && kind.Type == unix.CGROUP2_SUPER_MAGIC && kind.Flags&unix.ST_RDONLY != 0 {
			return root, nil
		}
	}
	_ = root.Close()
	return nil, errors.New("workload usage needs a read-only cgroup v2 mount")
}

func (c *collector) runWorkloadUsage(ctx context.Context) {
	cluster, configured := os.LookupEnv("IORI_WORKLOAD_USAGE_CLUSTER_ID")
	if !configured {
		return
	}
	collectorID := os.Getenv("IORI_OBSERVATION_COLLECTOR_UID")
	if !jwsv1.ValidID(cluster) || !contract.ValidPodUID(collectorID) {
		slog.Warn("workload usage collector identity unavailable")
		return
	}
	root, err := openCgroupMount()
	if err != nil {
		slog.Warn("workload usage requires a read-only cgroup v2 mount")
		return
	}
	defer root.Close()
	ticker := time.NewTicker(sampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.flushWorkloadUsage(ctx, root, cluster, collectorID)
		}
	}
}

func (c *collector) flushWorkloadUsage(ctx context.Context, root *os.Root, cluster, collectorID string) {
	scan, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	measurements, err := readCgroupSamples(scan, root, c.clock)
	if err != nil {
		slog.Warn("workload usage cgroup scan unavailable")
		return
	}
	if len(measurements) == 0 {
		return
	}
	var body strings.Builder
	for uid, point := range measurements {
		labels := fmt.Sprintf(`{cluster_id=%q,pod_uid=%q,collector_uid=%q,cgroup_inode=%q}`,
			cluster, uid, collectorID, strconv.FormatUint(point.inode, 10))
		fmt.Fprintf(&body, "%s%s %d %d\n", workloadusage.CPUCounter, labels, point.cpu, point.at)
		fmt.Fprintf(&body, "%s%s %d %d\n", workloadusage.Memory, labels, point.memory, point.at)
	}
	if !c.sinks.post(ctx, c.sinks.metricURL, "text/plain; version=0.0.4", strings.NewReader(body.String()), observationregistry.Tenant{}) {
		slog.Warn("workload usage metrics write failed")
	}
}

type cgroupSample struct {
	inode, cpu, memory uint64
	at                 int64
}

func readCgroupSamples(ctx context.Context, root *os.Root, now func() time.Time) (map[string]cgroupSample, error) {
	result := make(map[string]cgroupSample)
	seen := make(map[string]bool)
	for _, group := range podCgroups {
		dir, err := root.Open(group.parent)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		children, err := dir.ReadDir(maxNodePods + 1)
		_ = dir.Close()
		if err != nil && err != io.EOF {
			return nil, err
		}
		if len(children) > maxNodePods {
			return nil, errors.New("workload cgroup scan exceeds its node bound")
		}
		for _, child := range children {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			uid := group.uid(child.Name())
			if uid == "" || !child.IsDir() {
				continue
			}
			if seen[uid] {
				delete(result, uid)
				continue
			}
			seen[uid] = true
			if len(seen) > maxNodePods {
				return nil, errors.New("workload cgroup scan exceeds its node bound")
			}
			path := filepath.Join(group.parent, child.Name())
			if point, ok := readCgroupSample(root, path, now); ok {
				result[uid] = point
			}
		}
	}
	return result, ctx.Err()
}

func readCgroupSample(root *os.Root, name string, now func() time.Time) (cgroupSample, bool) {
	group, err := root.OpenRoot(name)
	if err != nil {
		return cgroupSample{}, false
	}
	defer group.Close()
	initial, err := group.Stat(".")
	if err != nil {
		return cgroupSample{}, false
	}
	stat, ok := initial.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return cgroupSample{}, false
	}
	cpu, cpuOK := readCgroupStat(group, "cpu.stat", "usage_usec")
	total, totalOK := readCgroupStat(group, "memory.current", "")
	cache, cacheOK := readCgroupStat(group, "memory.stat", "inactive_file")
	active, activeOK := readCgroupStat(group, "cgroup.events", "populated")
	current, err := root.Stat(name)
	if !cpuOK || !totalOK || !cacheOK || total < cache || !activeOK || active != 1 ||
		err != nil || !os.SameFile(initial, current) {
		return cgroupSample{}, false
	}
	return cgroupSample{inode: stat.Ino, cpu: cpu, memory: total - cache, at: now().UnixMilli()}, true
}

func readCgroupStat(group *os.Root, name, key string) (uint64, bool) {
	file, err := group.Open(name)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxStatBytes+1))
	if err != nil || len(raw) > maxStatBytes {
		return 0, false
	}
	value := strings.TrimSpace(string(raw))
	if key != "" {
		value = ""
		for line := range strings.SplitSeq(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] != key {
				continue
			}
			if len(fields) != 2 || value != "" {
				return 0, false
			}
			value = fields[1]
		}
	}
	number, err := strconv.ParseUint(value, 10, 64)
	return number, err == nil
}

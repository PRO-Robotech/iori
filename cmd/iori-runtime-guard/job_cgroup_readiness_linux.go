// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxRuntimeReadinessMessage = 4 << 20

// The guard checks its local runtime prerequisites before serving CRI. The
// Kubernetes identity of a Job Pod is verified during sandbox enrollment.
func checkJobPodCgroupReadiness(ctx context.Context, runtime kubeobserve.RuntimeConfig, profile jobPodCgroupConfig) error {
	if err := checkCgroupKernel(); err != nil {
		return err
	}
	return checkJobCgroupRuntime(ctx, runtime, profile)
}

func checkCgroupKernel() error {
	unavailable := errors.New("Job Pod cgroup observation requires host cgroup v2 and the cgroup descriptor and PID kernel APIs")
	root, err := trustedfile.OpenDirectory("/sys/fs/cgroup")
	if err != nil {
		return unavailable
	}
	defer root.Close()
	var fs unix.Statfs_t
	fd := int(root.Fd())
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return unavailable
	}
	child, err := unix.Openat2(fd, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return unavailable
	}
	defer unix.Close(child)
	var stat unix.Statx_t
	const fields = unix.STATX_INO | unix.STATX_MNT_ID
	if unix.Statx(child, "", unix.AT_EMPTY_PATH, fields, &stat) != nil || stat.Mask&fields != fields {
		return unavailable
	}
	pid, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return unavailable
	}
	return unix.Close(pid)
}

func checkJobCgroupRuntime(ctx context.Context, runtime kubeobserve.RuntimeConfig, profile jobPodCgroupConfig) error {
	ctx, cancel := context.WithTimeout(ctx, runtime.Timeout)
	defer cancel()
	unavailable := errors.New("could not verify the installed containerd cgroup driver and sandbox handler")
	conn, err := grpc.NewClient("passthrough:///iori-cgroup-readiness", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableRetry(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxRuntimeReadinessMessage)),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return kubeobserve.DialPinnedRuntime(ctx, runtime)
		}))
	if err != nil {
		return unavailable
	}
	defer conn.Close()
	client := cri.NewRuntimeServiceClient(conn)
	config, err := client.RuntimeConfig(ctx, &cri.RuntimeConfigRequest{})
	if err != nil || !profile.matchesRuntimeDriver(config.GetLinux()) {
		return unavailable
	}
	reply, err := client.Status(ctx, &cri.StatusRequest{Verbose: true})
	if err != nil || !profile.matchesRuntimeHandler(reply) {
		return unavailable
	}
	return nil
}

func (c jobPodCgroupConfig) matchesRuntimeDriver(linux *cri.LinuxRuntimeConfiguration) bool {
	if linux == nil {
		return false
	}
	switch c.Driver {
	case "cgroupfs":
		return linux.GetCgroupDriver() == cri.CgroupDriver_CGROUPFS
	case "systemd":
		return linux.GetCgroupDriver() == cri.CgroupDriver_SYSTEMD
	default:
		return false
	}
}

func (c jobPodCgroupConfig) matchesRuntimeHandler(status *cri.StatusResponse) bool {
	var ready, handlers int
	for _, condition := range status.GetStatus().GetConditions() {
		if condition.GetType() == cri.RuntimeReady {
			if !condition.GetStatus() {
				return false
			}
			ready++
		}
	}
	for _, handler := range status.GetRuntimeHandlers() {
		if handler.GetName() == c.RuntimeHandler {
			handlers++
		}
	}
	if ready != 1 || handlers != 1 {
		return false
	}
	// This projection is specific to the installed stock containerd. The
	// CRI driver is global, so also verify the exact named handler's options.
	var installed struct {
		Containerd struct {
			Runtimes map[string]struct {
				RuntimeType string                     `json:"runtimeType"`
				Sandboxer   string                     `json:"sandboxer"`
				Options     map[string]json.RawMessage `json:"options"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	if json.Unmarshal([]byte(status.GetInfo()["config"]), &installed) != nil {
		return false
	}
	handler := installed.Containerd.Runtimes[c.RuntimeHandler]
	if handler.RuntimeType != "io.containerd.runc.v2" || handler.Sandboxer != "podsandbox" {
		return false
	}
	switch c.Driver {
	case "systemd":
		return string(handler.Options["SystemdCgroup"]) == "true"
	case "cgroupfs":
		return string(handler.Options["SystemdCgroup"]) == "false"
	default:
		return false
	}
}

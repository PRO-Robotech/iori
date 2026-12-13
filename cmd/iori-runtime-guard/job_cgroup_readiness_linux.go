// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxReadinessObject = 4 << 20

func checkJobPodCgroupReadiness(ctx context.Context, cfg config, runtime kubeobserve.RuntimeConfig) error {
	if err := checkCgroupKernel(); err != nil {
		return err
	}
	if err := checkJobCgroupKubernetes(ctx, cfg); err != nil {
		return err
	}
	return checkJobCgroupRuntime(ctx, runtime, *cfg.JobPodCgroup)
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

type readinessObject struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string     `json:"name"`
		Namespace         string     `json:"namespace"`
		UID               string     `json:"uid"`
		DeletionTimestamp *time.Time `json:"deletionTimestamp"`
	} `json:"metadata"`
	Handler string `json:"handler"`
}

func (o readinessObject) matches(apiVersion, kind, name string) bool {
	return o.APIVersion == apiVersion && o.Kind == kind && o.Metadata.Name == name &&
		o.Metadata.Namespace == "" && jwsv1.ValidID(o.Metadata.UID) && o.Metadata.DeletionTimestamp == nil
}

func checkJobCgroupKubernetes(ctx context.Context, cfg config) error {
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	origin, err := ioriclient.NormalizeOrigin(cfg.Kubernetes.Origin)
	if err != nil {
		return errors.New("could not verify the Kubernetes origin for Job Pod cgroup observation")
	}
	token, err := cfg.Kubernetes.credential(ctx)
	if err != nil {
		return err
	}
	transport, err := ioriclient.NewSingleExchangeTransport(cfg.Kubernetes.CAFile)
	if err != nil {
		return errors.New("could not load Kubernetes trust roots for Job Pod cgroup observation")
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	node, err := readJobCgroupObject(ctx, client, origin+"/api/v1/nodes/"+cfg.Runtime.NodeName, token)
	if err != nil || !node.matches("v1", "Node", cfg.Runtime.NodeName) || node.Metadata.UID != cfg.NodeUID {
		return errors.New("could not verify the installed Kubernetes Node identity for Job Pod cgroup observation")
	}
	profile := cfg.JobPodCgroup
	class, err := readJobCgroupObject(ctx, client, origin+"/apis/node.k8s.io/v1/runtimeclasses/"+profile.RuntimeClass, token)
	if err != nil || !class.matches("node.k8s.io/v1", "RuntimeClass", profile.RuntimeClass) || class.Handler != profile.RuntimeHandler {
		return errors.New("could not verify the installed Kubernetes RuntimeClass handler for Job Pod cgroup observation")
	}
	return nil
}

func readJobCgroupObject(ctx context.Context, client *http.Client, endpoint, token string) (readinessObject, error) {
	unavailable := errors.New("Kubernetes readiness object unavailable")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return readinessObject{}, unavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	res, err := client.Do(req)
	if err != nil {
		return readinessObject{}, unavailable
	}
	defer res.Body.Close()
	mediaType, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if res.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) || len(res.Header.Values("Content-Type")) != 1 ||
		len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > maxReadinessObject {
		return readinessObject{}, unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReadinessObject+1))
	var out readinessObject
	if err != nil || ctx.Err() != nil || len(raw) > maxReadinessObject || !utf8.Valid(raw) || json.Unmarshal(raw, &out) != nil {
		return readinessObject{}, unavailable
	}
	return out, nil
}

func checkJobCgroupRuntime(ctx context.Context, runtime kubeobserve.RuntimeConfig, profile jobPodCgroupConfig) error {
	ctx, cancel := context.WithTimeout(ctx, runtime.Timeout)
	defer cancel()
	unavailable := errors.New("could not verify the installed containerd cgroup driver and sandbox handler")
	conn, err := grpc.NewClient("passthrough:///iori-cgroup-readiness", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableRetry(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxReadinessObject)),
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	task "github.com/containerd/containerd/api/types/task"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/testfs"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const cgroupTestPodUID = kubeobserve.UID("12345678-1234-4234-9234-123456789abc")
const cgroupTestHandler = "iori-exec"

func TestPodCgroupParent(t *testing.T) {
	const escaped = "pod12345678_1234_4234_9234_123456789abc"
	for _, tt := range []struct {
		driver podCgroupDriver
		qos    podCgroupQoS
		want   string
	}{
		{podCgroupCgroupfs, podCgroupGuaranteed, "/kubepods/pod" + string(cgroupTestPodUID)},
		{podCgroupCgroupfs, podCgroupBurstable, "/kubepods/burstable/pod" + string(cgroupTestPodUID)},
		{podCgroupCgroupfs, podCgroupBestEffort, "/kubepods/besteffort/pod" + string(cgroupTestPodUID)},
		{podCgroupSystemd, podCgroupGuaranteed, "/kubepods.slice/kubepods-" + escaped + ".slice"},
		{podCgroupSystemd, podCgroupBurstable, "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-" + escaped + ".slice"},
		{podCgroupSystemd, podCgroupBestEffort, "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-" + escaped + ".slice"},
		{podCgroupSystemd, "", ""},
		{"", podCgroupGuaranteed, ""},
	} {
		if got := podCgroupParent(tt.driver, tt.qos, cgroupTestPodUID); got != tt.want {
			t.Errorf("parent for %q / %q = %q, want %q", tt.driver, tt.qos, got, tt.want)
		}
	}
	if got := podCgroupParent(podCgroupCgroupfs, podCgroupGuaranteed, ".."); got != "" {
		t.Errorf("constructed a cgroup path for a malformed Pod UID: %q", got)
	}
}

func TestPodCgroupEmptyRequiresTheOriginalDirectoryAndWellFormedEvents(t *testing.T) {
	tree := newPodCgroupFixture(t, podCgroupCgroupfs)
	parent := podCgroupParent(tree.driver, podCgroupGuaranteed, cgroupTestPodUID)
	relative := strings.TrimPrefix(parent, "/")
	dir := filepath.Join(tree.rootPath, relative)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pinned, err := openKernelChild(tree.root, relative, unix.O_DIRECTORY)
	if err != nil {
		t.Fatal(err)
	}
	w := &podCgroupWitness{tree: tree, dir: pinned, relative: relative}
	t.Cleanup(func() { _ = w.Close() })

	events := filepath.Join(dir, "cgroup.events")
	requireObservation := func(want error) {
		t.Helper()
		if _, err := w.observeEmpty(); !errors.Is(err, want) {
			t.Fatalf("observed %v, want %v", err, want)
		}
	}
	requireObservation(kubeobserve.ErrRuntimeUnavailable)
	for _, tt := range []struct {
		events string
		want   error
	}{
		{"populated 0\nfrozen 0\n", nil},
		{"populated 1\nfrozen 0\n", errPodCgroupPopulated},
		{"frozen 0\n", kubeobserve.ErrRuntimeUnavailable},
		{"populated 0\npopulated 0\n", kubeobserve.ErrRuntimeUnavailable},
		{"populated 00\n", kubeobserve.ErrRuntimeUnavailable},
		{"populated 0", kubeobserve.ErrRuntimeUnavailable},
		{"populated 0 extra\n", kubeobserve.ErrRuntimeUnavailable},
		{"populated\t0\n", kubeobserve.ErrRuntimeUnavailable},
		{"populated 0\n" + strings.Repeat("x", maxCgroupEvents), kubeobserve.ErrRuntimeUnavailable},
	} {
		writePodCgroupFixture(t, events, tt.events)
		requireObservation(tt.want)
	}
	if err := os.Remove(events); err != nil {
		t.Fatal(err)
	}
	fakeEvents := filepath.Join(tree.rootPath, "fake.events")
	writePodCgroupFixture(t, fakeEvents, "populated 0\n")
	if err := os.Symlink(fakeEvents, events); err != nil {
		t.Fatal(err)
	}
	requireObservation(kubeobserve.ErrRuntimeUnavailable)
	if err := os.Remove(events); err != nil {
		t.Fatal(err)
	}
	writePodCgroupFixture(t, events, "populated 0\n")
	requireObservation(nil)

	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	requireObservation(kubeobserve.ErrRuntimeUnavailable)
	if err := os.Symlink(dir+".old", dir); err != nil {
		t.Fatal(err)
	}
	requireObservation(kubeobserve.ErrRuntimeUnavailable)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writePodCgroupFixture(t, events, "populated 0\n")
	requireObservation(kubeobserve.ErrRuntimeUnavailable)
}

func TestPodCgroupRejectsAnUnverifiedFilesystem(t *testing.T) {
	dir, err := openKernelDirectory(testfs.PrivateDir(t), unix.CGROUP2_SUPER_MAGIC)
	if dir != nil || !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) {
		t.Fatalf("ordinary filesystem accepted as cgroup v2: dir=%v, err=%v", dir, err)
	}
}

func TestPodCgroupEnrollmentRequiresExactAdmissionAndLiveSandbox(t *testing.T) {
	tree := newPodCgroupFixture(t, podCgroupSystemd)
	admitted := podCgroupAdmission{Pod: kubeobserve.Pod{UID: cgroupTestPodUID, Name: "protected-job-pod",
		Namespace: "protected", NodeName: "fixture-node"}, NamespaceUID: "protected-namespace-uid",
		QoS: podCgroupBurstable, RuntimeHandler: cgroupTestHandler}
	parent := podCgroupParent(tree.driver, admitted.QoS, admitted.Pod.UID)
	sandboxID, pid := strings.Repeat("a", 64), strconv.Itoa(os.Getpid())
	leaf := "cri-containerd-" + sandboxID + ".scope"
	leafPath := parent + "/" + leaf
	podDir := filepath.Join(tree.rootPath, strings.TrimPrefix(parent, "/"))
	events := filepath.Join(podDir, "cgroup.events")
	pidMembership := filepath.Join(tree.proc.Name(), pid, "cgroup")
	writePodCgroupFixture(t, events, "populated 1\n")
	writePodCgroupFixture(t, filepath.Join(podDir, "cgroup.procs"), "")
	writePodCgroupFixture(t, filepath.Join(podDir, leaf, "cgroup.procs"), pid+"\n")
	writePodCgroupFixture(t, pidMembership, "0::"+leafPath+"\n")
	upstream := &podCgroupTestRuntime{id: sandboxID}
	native := &podCgroupTestTasks{id: sandboxID, pid: uint32(os.Getpid())}
	native.running.Store(true)
	f := newGuardTestFixtureForClass(t, upstream, cgroupTestHandler, native)
	admitted.Scope = f.config.Scope
	run := &cri.RunPodSandboxRequest{RuntimeHandler: cgroupTestHandler, Config: &cri.PodSandboxConfig{
		Metadata: upstream.podMetadata(), Linux: &cri.LinuxPodSandboxConfig{CgroupParent: parent},
	}}
	_, err := f.guard.withLifecycle(f.ctx, 5*time.Second, func(ctx context.Context) (any, error) {
		result, err := mutate(ctx, f.guard, run, f.guard.runtime.RunPodSandbox)
		if err != nil {
			return nil, err
		}
		enroll := func() (*podCgroupWitness, error) {
			return f.guard.enrollPodCgroup(ctx, tree, admitted, run, result)
		}
		requireDenied := func() {
			t.Helper()
			if w, err := enroll(); w != nil || !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) {
				t.Fatalf("uncorroborated enrollment accepted: witness=%v, err=%v", w, err)
			}
		}
		run.Config.Linux.CgroupParent = filepath.Base(parent)
		requireDenied()
		run.Config.Linux.CgroupParent = podCgroupParent(tree.driver, podCgroupGuaranteed, admitted.Pod.UID)
		requireDenied()
		run.Config.Linux.CgroupParent = parent
		admitted.Scope.RuntimeEpoch = "another-epoch"
		requireDenied()
		admitted.Scope = f.config.Scope
		run.Config.Metadata.Uid = "87654321-4321-4321-8321-cba987654321"
		requireDenied()
		run.Config.Metadata.Uid = string(cgroupTestPodUID)
		native.running.Store(false)
		requireDenied()
		native.running.Store(true)
		writePodCgroupFixture(t, pidMembership, "1:memory:"+leafPath+"\n0::"+leafPath+"\n")
		requireDenied()
		writePodCgroupFixture(t, pidMembership, "0::"+parent+"/another-sandbox.scope\n")
		requireDenied()
		writePodCgroupFixture(t, pidMembership, "0::"+leafPath+"\n")
		leafMembers := filepath.Join(podDir, leaf, "cgroup.procs")
		writePodCgroupFixture(t, leafMembers, strconv.Itoa(os.Getpid()+1)+"\n")
		requireDenied()
		writePodCgroupFixture(t, leafMembers, pid+"\n")

		w, err := enroll()
		if err != nil || w == nil {
			t.Fatalf("live native sandbox did not enroll: witness=%v, err=%v", w, err)
		}
		defer w.Close()
		key := podCgroupKey{Scope: f.config.Scope, NamespaceUID: admitted.NamespaceUID, PodUID: admitted.Pod.UID, SandboxID: sandboxID}
		if _, err := w.requireEmpty(ctx, key); !errors.Is(err, errPodCgroupPopulated) {
			t.Fatalf("empty direct process file hid a populated subtree: %v", err)
		}
		writePodCgroupFixture(t, events, "populated 0\n")
		if _, err := w.requireEmpty(ctx, key); err != nil {
			t.Fatalf("empty enrolled cgroup: %v", err)
		}
		wrong := key
		wrong.Scope.NodeUID = "another-node"
		if _, err := w.requireEmpty(ctx, wrong); !errors.Is(err, kubeobserve.ErrRuntimeUnavailable) {
			t.Fatalf("accepted the cgroup for another scope: %v", err)
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newPodCgroupFixture(t *testing.T, driver podCgroupDriver) *podCgroupTree {
	t.Helper()
	rootPath, procPath := testfs.PrivateDir(t), t.TempDir()
	root, err := trustedfile.OpenDirectory(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	proc, err := os.Open(procPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proc.Close() })
	return &podCgroupTree{driver: driver, rootPath: rootPath, root: root, proc: proc}
}

func writePodCgroupFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

type podCgroupTestRuntime struct {
	guardTestRuntime
	id string
}

func (r *podCgroupTestRuntime) podMetadata() *cri.PodSandboxMetadata {
	return &cri.PodSandboxMetadata{Uid: string(cgroupTestPodUID), Name: "protected-job-pod", Namespace: "protected", Attempt: 2}
}

func (r *podCgroupTestRuntime) RunPodSandbox(context.Context, *cri.RunPodSandboxRequest) (*cri.RunPodSandboxResponse, error) {
	return &cri.RunPodSandboxResponse{PodSandboxId: r.id}, nil
}

func (r *podCgroupTestRuntime) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if req.GetPodSandboxId() != r.id {
		return nil, status.Error(codes.NotFound, "unknown sandbox")
	}
	return &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{Id: r.id, RuntimeHandler: cgroupTestHandler,
		Metadata: r.podMetadata(), CreatedAt: 1, State: cri.PodSandboxState_SANDBOX_READY}}, nil
}

type podCgroupTestTasks struct {
	tasks.UnimplementedTasksServer
	id      string
	pid     uint32
	running atomic.Bool
}

func (s *podCgroupTestTasks) Get(ctx context.Context, req *tasks.GetRequest) (*tasks.GetResponse, error) {
	if !s.running.Load() || req.GetContainerID() != s.id || req.GetExecID() != "" ||
		!slices.Equal(metadata.ValueFromIncomingContext(ctx, "containerd-namespace"), []string{"k8s.io"}) {
		return nil, status.Error(codes.NotFound, "unknown live sandbox task")
	}
	return &tasks.GetResponse{Process: &task.Process{ID: s.id, ContainerID: s.id, Pid: s.pid, Status: task.Status_RUNNING}}, nil
}

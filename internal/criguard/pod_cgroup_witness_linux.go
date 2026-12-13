// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	task "github.com/containerd/containerd/api/types/task"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/metadata"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// A trusted Kubernetes admission decision supplies these fields independently
// of the sandbox request, before it is passed to the private runtime.
type podCgroupAdmission struct {
	Scope          kubeobserve.ManifestBirthScope
	Pod            kubeobserve.Pod
	NamespaceUID   kubeobserve.UID
	QoS            podCgroupQoS
	RuntimeHandler string
}

type podCgroupKey struct {
	Scope        kubeobserve.ManifestBirthScope
	NamespaceUID kubeobserve.UID
	PodUID       kubeobserve.UID
	SandboxID    string
}

type podCgroupWitness struct {
	guard    *Guard
	tree     *podCgroupTree
	key      podCgroupKey
	relative string
	dir      *os.File
	sandbox  podCgroupSandbox
}

// enrollPodCgroup runs under the Guard lifecycle lock after a successful native
// RunPodSandbox and before releasing the reply. A live sandbox must establish
// the binding to the Pod's root, using both native task identity and kernel
// membership. No witness is recovered from a Pod path after the fact.
func (g *Guard) enrollPodCgroup(ctx context.Context, tree *podCgroupTree, admitted podCgroupAdmission,
	run *cri.RunPodSandboxRequest, result *cri.RunPodSandboxResponse,
) (*podCgroupWitness, error) {
	requested := run.GetConfig().GetMetadata()
	pod, sandboxID := admitted.Pod, result.GetPodSandboxId()
	if tree == nil || admitted.Scope != g.cfg.Scope || !jwsv1.ValidID(string(admitted.NamespaceUID)) ||
		pod.NodeName == "" || pod.NodeName != g.cfg.Runtime.NodeName || pod.DeletionTimestamp != nil ||
		!policyDNSName(pod.Name) || !policyDNSName(pod.Namespace) || !sandboxMatchesPod(requested, pod) ||
		run.GetRuntimeHandler() != admitted.RuntimeHandler ||
		!containerID.MatchString(sandboxID) || g.cfg.Runtime.Incarnation == "" ||
		g.cfg.Runtime.Incarnation != g.cfg.Scope.RuntimeIncarnation {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	parent := podCgroupParent(tree.driver, admitted.QoS, pod.UID)
	if parent == "" || run.GetConfig().GetLinux().GetCgroupParent() != parent || !g.current(ctx) {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	first, err := g.liveSandboxTask(ctx, sandboxID, admitted.RuntimeHandler, requested)
	if err != nil {
		return nil, err
	}
	pidfd, err := unix.PidfdOpen(int(first.pid), 0)
	if err != nil {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	defer unix.Close(pidfd)
	pid := strconv.FormatUint(uint64(first.pid), 10)
	proc, err := openKernelChild(tree.proc, pid, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer proc.Close()

	relative := strings.TrimPrefix(parent, "/")
	dir, err := openKernelChild(tree.root, relative, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	retain := false
	defer func() {
		if !retain {
			_ = dir.Close()
		}
	}()
	leaf := sandboxID
	if tree.driver == podCgroupSystemd {
		leaf = "cri-containerd-" + sandboxID + ".scope"
	}
	sandboxDir, err := openKernelChild(dir, leaf, unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer sandboxDir.Close()

	expected := parent + "/" + leaf
	if !sandboxCgroupMember(proc, sandboxDir, expected, pid) {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	last, err := g.liveSandboxTask(ctx, sandboxID, admitted.RuntimeHandler, requested)
	if err != nil || last != first || !g.current(ctx) ||
		!sandboxCgroupMember(proc, sandboxDir, expected, pid) ||
		!sameKernelChild(dir, leaf, sandboxDir) || !tree.samePodDirectory(relative, dir) || !livePID(pidfd) || ctx.Err() != nil {
		return nil, kubeobserve.ErrRuntimeUnavailable
	}
	retain = true
	return &podCgroupWitness{
		guard: g, tree: tree, relative: relative, dir: dir,
		key: podCgroupKey{Scope: g.cfg.Scope, NamespaceUID: admitted.NamespaceUID, PodUID: pod.UID, SandboxID: sandboxID},
		sandbox: podCgroupSandbox{name: pod.Name, namespace: pod.Namespace, handler: admitted.RuntimeHandler,
			attempt: requested.GetAttempt(), createdAt: first.createdAt},
	}, nil
}

func sandboxMatchesPod(observed *cri.PodSandboxMetadata, pod kubeobserve.Pod) bool {
	return observed.GetUid() == string(pod.UID) && observed.GetName() == pod.Name && observed.GetNamespace() == pod.Namespace
}

type sandboxTask struct {
	pid       uint32
	createdAt int64
}

func (g *Guard) liveSandboxTask(ctx context.Context, id, handler string, requested *cri.PodSandboxMetadata) (sandboxTask, error) {
	sandbox := g.liveSandbox(ctx, id)
	seen := sandbox.GetMetadata()
	if sandbox == nil || requested == nil || sandbox.GetRuntimeHandler() != handler || seen.GetUid() != requested.GetUid() ||
		seen.GetName() != requested.GetName() || seen.GetNamespace() != requested.GetNamespace() || seen.GetAttempt() != requested.GetAttempt() {
		return sandboxTask{}, kubeobserve.ErrRuntimeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	native := metadata.NewOutgoingContext(ctx, metadata.Pairs("containerd-namespace", "k8s.io"))
	response, err := g.tasks.Get(native, &tasks.GetRequest{ContainerID: id})
	process := response.GetProcess()
	if err != nil || process.GetID() != id || process.GetStatus() != task.Status_RUNNING ||
		process.GetPid() == 0 || process.GetPid() > math.MaxInt32 ||
		(process.GetContainerID() != "" && process.GetContainerID() != id) {
		return sandboxTask{}, kubeobserve.ErrRuntimeUnavailable
	}
	return sandboxTask{pid: process.GetPid(), createdAt: sandbox.GetCreatedAt()}, nil
}

func livePID(pidfd int) bool {
	ready, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
	return err == nil && ready == 0
}

func sandboxCgroupMember(proc, leaf *os.File, expected, pid string) bool {
	membership, err := readKernelChild(proc, "cgroup", maxCgroupEvents)
	if err != nil || membership != "0::"+expected+"\n" {
		return false
	}
	members, err := readKernelChild(leaf, "cgroup.procs", maxSandboxCgroupPIDs)
	if err != nil {
		return false
	}
	for member := range strings.SplitSeq(members, "\n") {
		if member == pid {
			return true
		}
	}
	return false
}

// requireEmpty observes the enrolled subtree during the active runtime epoch.
// The caller must serialize the observation with the Guard lifecycle mutations.
// A successful sample is scoped to this key and this instant.
func (w *podCgroupWitness) requireEmpty(ctx context.Context, key podCgroupKey) (time.Time, error) {
	if w == nil || w.guard == nil || w.key != key || !w.guard.current(ctx) {
		return time.Time{}, kubeobserve.ErrRuntimeUnavailable
	}
	sampled, err := w.observeEmpty()
	if err != nil {
		return sampled, err
	}
	if !w.guard.current(ctx) {
		return time.Time{}, kubeobserve.ErrRuntimeUnavailable
	}
	return sampled, nil
}

func (w *podCgroupWitness) pathCurrent() bool {
	return w.tree.samePodDirectory(w.relative, w.dir)
}

func (w *podCgroupWitness) observeEmpty() (time.Time, error) {
	if !w.pathCurrent() {
		return time.Time{}, kubeobserve.ErrRuntimeUnavailable
	}
	populated, err := cgroupPopulated(w.dir)
	sampled := time.Now().UTC()
	if err != nil || !w.pathCurrent() {
		return time.Time{}, kubeobserve.ErrRuntimeUnavailable
	}
	if populated {
		return sampled, errPodCgroupPopulated
	}
	return sampled, nil
}

func (w *podCgroupWitness) Close() error {
	return w.dir.Close()
}

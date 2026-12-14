// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"time"

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/api/types/task"
	"google.golang.org/grpc/metadata"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type pendingExecStart struct {
	work             context.Context
	birth            kubeobserve.ManifestBirth
	authorizedAt     int64
	terminalJobUID   kubeobserve.UID
	prepareQuery     workloaddelivery.PrepareQuery
	prepareWriterUID uint32
	terminalOutcome  chan bool
}

func (g *Guard) beginExecStart(ctx context.Context, grant startGrant) *pendingExecStart {
	if !grant.execRequired {
		return nil
	}
	start := &pendingExecStart{work: ctx, birth: grant.birth, terminalJobUID: grant.terminalJobUID,
		prepareQuery: grant.prepareQuery, prepareWriterUID: grant.prepareWriterUID}
	if grant.terminalJobUID != "" {
		start.terminalOutcome = make(chan bool, 1)
	}
	g.execMu.Lock()
	g.execStart = start
	g.execMu.Unlock()
	return start
}

func (g *Guard) finishExecStart(start *pendingExecStart) int64 {
	if start == nil {
		return 0
	}
	g.execMu.Lock()
	defer g.execMu.Unlock()
	g.execStart = nil
	return start.authorizedAt
}

// AuthorizeExecStart spends the authorization for one physical CREATE. The
// installed hook calls it synchronously while Start owns the lifecycle lock.
func (g *Guard) AuthorizeExecStart(ctx context.Context, id, sandbox string, podUID kubeobserve.UID) (kubeobserve.ManifestBirth, error) {
	auth, err := g.AuthorizeObservedExecStart(ctx, id, sandbox, podUID)
	return auth.Birth, err
}

// AuthorizeObservedExecStart also supplies the eventual Start verdict for an
// eligible Job. The hook can acknowledge enrollment before Start replies.
func (g *Guard) AuthorizeObservedExecStart(ctx context.Context, id, sandbox string, podUID kubeobserve.UID) (kubeobserve.ExecStartAuthorization, error) {
	if g == nil || g.cfg.ExecRuntimeClass == "" {
		return kubeobserve.ExecStartAuthorization{}, kubeobserve.ErrRuntimeUnavailable
	}
	g.execMu.Lock()
	start := g.execStart
	allowed := start != nil && start.authorizedAt == 0 && start.work.Err() == nil &&
		start.birth.Key.ContainerID == id && start.birth.Key.SandboxID == sandbox && start.birth.Key.PodUID == podUID
	g.execMu.Unlock()
	if !allowed || ctx.Err() != nil {
		return kubeobserve.ExecStartAuthorization{}, kubeobserve.ErrRuntimeUnavailable
	}
	birth, err := g.ReadManifestBirth(ctx, start.birth.Key)
	if err != nil || birth != start.birth {
		return kubeobserve.ExecStartAuthorization{}, kubeobserve.ErrRuntimeUnavailable
	}
	g.execMu.Lock()
	defer g.execMu.Unlock()
	if g.execStart != start || start.authorizedAt != 0 || start.work.Err() != nil || ctx.Err() != nil ||
		g.ctx.Err() != nil || g.failed.Load() || !g.journal.Active() {
		return kubeobserve.ExecStartAuthorization{}, kubeobserve.ErrRuntimeUnavailable
	}
	start.authorizedAt = time.Now().UnixNano()
	return kubeobserve.ExecStartAuthorization{Birth: birth, JobUID: start.terminalJobUID, TerminalOutcome: start.terminalOutcome,
		PrepareQuery: start.prepareQuery, PrepareWriterUID: start.prepareWriterUID}, nil
}

// ReadContainerExec returns producer evidence only while the same authorized
// Start still names a live CRI container and the matching native init task.
func (g *Guard) ReadContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey,
	history kubeobserve.ContainerExecHistory,
) (kubeobserve.ContainerExec, error) {
	if g == nil || g.cfg.ExecRuntimeClass == "" || history == nil || key.Scope != g.cfg.Scope ||
		key.ContainerName != managedContainerName || !containerID.MatchString(key.ContainerID) {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	first, err := g.readLiveExec(ctx, key)
	if err != nil {
		return kubeobserve.ContainerExec{}, err
	}
	fact, err := history.ReadContainerExec(ctx, key)
	if err != nil || fact.Key != key || fact.HostPID != first.hostPID {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	last, err := g.readLiveExec(ctx, key)
	if err != nil || last != first || ctx.Err() != nil || g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.ContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return fact, nil
}

type liveExec struct {
	startedAt int64
	hostPID   uint32
}

func (grant startGrant) matchesExecStart(startedAt int64) bool {
	return grant.execAuthorizedAt > 0 && startedAt >= grant.execAuthorizedAt && startedAt <= grant.execCompletedAt
}

func (g *Guard) readLiveExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (liveExec, error) {
	select {
	case <-ctx.Done():
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	case <-g.ctx.Done():
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	case g.lifecycle <- struct{}{}:
		defer func() { <-g.lifecycle }()
	}
	grant, found := g.starts[key.ContainerID]
	if !found || !grant.execRequired || !grant.started || grant.birth.Key != key || !g.current(ctx) {
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	sandbox, seen := g.liveSandbox(ctx, key.SandboxID), g.liveContainer(ctx, grant.identity)
	if !grant.matchesAttempt(sandbox, seen) || seen.GetState() != cri.ContainerState_CONTAINER_RUNNING || seen.GetFinishedAt() != 0 ||
		!grant.matchesExecStart(seen.GetStartedAt()) {
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	// An empty exec ID asks containerd for the init task, under the k8s.io namespace.
	native := metadata.NewOutgoingContext(ctx, metadata.Pairs("containerd-namespace", "k8s.io"))
	reply, err := g.tasks.Get(native, &tasks.GetRequest{ContainerID: key.ContainerID})
	process := reply.GetProcess()
	if err != nil || process.GetID() != key.ContainerID || process.GetPid() == 0 || process.GetStatus() != task.Status_RUNNING ||
		(process.GetContainerID() != "" && process.GetContainerID() != key.ContainerID) {
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	if birth, err := g.ReadManifestBirth(ctx, key); err != nil || birth != grant.birth {
		return liveExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return liveExec{startedAt: seen.GetStartedAt(), hostPID: process.GetPid()}, nil
}

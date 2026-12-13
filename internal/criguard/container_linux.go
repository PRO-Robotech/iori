// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"regexp"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

type startGrant struct {
	identity         kubeobserve.CreatedContainerIdentity
	expected         kubeobserve.ExpectedImageConfig
	birth            kubeobserve.ManifestBirth
	createdAt        int64 // CRI's creation timestamp, separate from native metadata.
	sandboxAt        int64
	started          bool
	execRequired     bool
	terminalJobUID   kubeobserve.UID
	prepareQuery     workloaddelivery.PrepareQuery
	prepareWriterUID uint32
	execAuthorizedAt int64 // Also spends the one hook authorization if Start subsequently fails.
	execCompletedAt  int64
}

func (g *Guard) createContainer(ctx context.Context, request *cri.CreateContainerRequest) (*cri.CreateContainerResponse, error) {
	name := request.GetConfig().GetMetadata().GetName()
	sandboxID := request.GetPodSandboxId()
	if !containerID.MatchString(sandboxID) || name == "" || request.GetSandboxConfig().GetMetadata().GetUid() == "" {
		return nil, status.Error(codes.InvalidArgument, "CREATE requires an exact sandbox and container identity")
	}
	sandbox := g.liveSandbox(ctx, sandboxID)
	if sandbox == nil {
		return nil, status.Error(codes.FailedPrecondition, "CREATE sandbox could not be confirmed")
	}
	supplied, actual := request.GetSandboxConfig().GetMetadata(), sandbox.GetMetadata()
	if supplied.GetUid() != actual.GetUid() || supplied.GetName() != actual.GetName() ||
		supplied.GetNamespace() != actual.GetNamespace() || supplied.GetAttempt() != actual.GetAttempt() {
		return nil, status.Error(codes.PermissionDenied, "CREATE sandbox does not match the installed runtime")
	}
	decision, err := g.cfg.PodPolicy.ResolveCreate(ctx, request, actual)
	if errors.Is(err, ErrPolicyUnavailable) {
		return nil, status.Error(codes.Unavailable, "Kubernetes CREATE policy observation unavailable")
	}
	if err != nil || decision.NamespaceUID == "" || decision.Pod.NodeName != g.cfg.Runtime.NodeName ||
		string(decision.Pod.UID) != actual.GetUid() || decision.Pod.Name != actual.GetName() || decision.Pod.Namespace != actual.GetNamespace() ||
		decision.Pod.DeletionTimestamp != nil || decision.Expected.ManifestDigest == "" || decision.Expected.ConfigDigest == "" {
		return nil, status.Error(codes.PermissionDenied, "CREATE is outside the installed Kubernetes image policy")
	}
	result, err := mutate(ctx, g, request, g.runtime.CreateContainer)
	if err != nil {
		return nil, err
	}
	id := result.GetContainerId()
	_, exists := g.starts[id]
	if !containerID.MatchString(id) || id == sandboxID || exists {
		g.retire()
		return nil, status.Error(codes.Unavailable, "runtime returned an uncertain CREATE identity")
	}
	identity := kubeobserve.CreatedContainerIdentity{Pod: decision.Pod, ContainerID: id, SandboxID: sandboxID,
		ContainerName: name, Attempt: request.GetConfig().GetMetadata().GetAttempt()}
	seen := g.liveContainer(ctx, identity)
	if !exactCreated(seen) {
		g.retire()
		return nil, status.Error(codes.Unavailable, "runtime returned an unconfirmed CREATE attempt")
	}
	birth, err := g.journal.RecordCreatedContainer(ctx, g.metadata, identity, decision.NamespaceUID, decision.Expected)
	if err != nil {
		if g.current(ctx) {
			// At this point the upstream confirmed the exact new ID and no
			// Start can enter. Removing it releases kubelet's attempt name.
			_, _ = mutate(ctx, g, &cri.RemoveContainerRequest{ContainerId: id}, g.runtime.RemoveContainer)
		}
		return nil, status.Error(codes.FailedPrecondition, "selected OCI manifest was not confirmed at CREATE")
	}
	g.starts[id] = startGrant{identity: identity, expected: decision.Expected, birth: birth,
		createdAt: seen.GetCreatedAt(), sandboxAt: sandbox.GetCreatedAt(), terminalJobUID: decision.TerminalJobUID,
		prepareQuery: decision.PrepareQuery, prepareWriterUID: decision.PrepareWriterUID, execRequired: !decision.Exempt &&
			name == managedContainerName && g.cfg.ExecRuntimeClass != "" && decision.RuntimeClassName == g.cfg.ExecRuntimeClass}
	return result, nil
}

func (g *Guard) startContainer(ctx context.Context, request *cri.StartContainerRequest) (*cri.StartContainerResponse, error) {
	id := request.GetContainerId()
	grant, found := g.starts[id]
	if !found {
		return nil, status.Error(codes.FailedPrecondition, "Start requires a CREATE receipt from the active epoch")
	}
	sandbox := g.liveSandbox(ctx, grant.identity.SandboxID)
	seen := g.liveContainer(ctx, grant.identity)
	if !grant.matchesAttempt(sandbox, seen) {
		return nil, status.Error(codes.FailedPrecondition, "Start does not match the recorded runtime attempt")
	}
	birth, err := g.journal.ReadManifestBirth(ctx, grant.birth.Key)
	if err != nil || birth != grant.birth {
		return nil, status.Error(codes.FailedPrecondition, "Start requires the exact durable CREATE receipt")
	}
	if seen.GetState() == cri.ContainerState_CONTAINER_RUNNING {
		startedAt := seen.GetStartedAt()
		if grant.started && startedAt >= birth.RecordedAt.UnixNano() && (!grant.execRequired || grant.matchesExecStart(startedAt)) {
			return &cri.StartContainerResponse{}, nil
		}
		g.retire()
		return nil, status.Error(codes.Unavailable, "runtime started an attempt outside the CREATE gate")
	}
	if grant.started || !exactCreated(seen) {
		return nil, status.Error(codes.FailedPrecondition, "Start is no longer valid for the CREATE attempt")
	}
	if grant.execAuthorizedAt != 0 {
		return nil, status.Error(codes.FailedPrecondition, "Start already spent the exec hook authorization")
	}
	native, err := g.metadata.ObserveCreated(ctx, grant.identity, grant.expected)
	if err != nil || native.ManifestDigest != birth.ManifestDigest || native.ImageReference != birth.ImageReference ||
		native.ConfigDigest != birth.ConfigDigest || native.ManifestMediaType != birth.ManifestMediaType ||
		native.ManifestSize != birth.ManifestSize || !native.ContainerCreatedAt.Equal(birth.ContainerCreatedAt) {
		return nil, status.Error(codes.FailedPrecondition, "runtime manifest no longer matches the durable CREATE receipt")
	}
	return g.startAuthorizedContainer(ctx, request, grant)
}

func (g *Guard) startAuthorizedContainer(ctx context.Context, request *cri.StartContainerRequest, grant startGrant) (*cri.StartContainerResponse, error) {
	id := request.GetContainerId()
	attempt := g.beginExecStart(ctx, grant)
	if attempt != nil {
		g.terminalStartOutcome = attempt.terminalOutcome
	}
	result, err := mutate(ctx, g, request, g.runtime.StartContainer)
	grant.execAuthorizedAt = g.finishExecStart(attempt)
	if err != nil {
		g.starts[id] = grant
		return result, err
	}
	if grant.execRequired {
		if grant.execAuthorizedAt == 0 {
			g.retire()
			return nil, status.Error(codes.Unavailable, "runtime started an attempt outside the exec hook gate")
		}
		grant.execCompletedAt = time.Now().UnixNano()
	}
	grant.started = true
	g.starts[id] = grant
	return result, nil
}

func (grant startGrant) matchesAttempt(sandbox *cri.PodSandboxStatus, seen *cri.ContainerStatus) bool {
	pod, metadata := grant.identity.Pod, sandbox.GetMetadata()
	return sandbox != nil && seen != nil && sandbox.GetCreatedAt() == grant.sandboxAt && seen.GetCreatedAt() == grant.createdAt &&
		metadata.GetUid() == string(pod.UID) && metadata.GetName() == pod.Name && metadata.GetNamespace() == pod.Namespace
}

func (g *Guard) liveSandbox(ctx context.Context, id string) *cri.PodSandboxStatus {
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	response, err := g.runtime.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: id})
	sandbox := response.GetStatus()
	if err != nil || sandbox.GetId() != id || sandbox.GetState() != cri.PodSandboxState_SANDBOX_READY ||
		sandbox.GetCreatedAt() <= 0 || sandbox.GetMetadata().GetUid() == "" {
		return nil
	}
	return sandbox
}

func (g *Guard) liveContainer(ctx context.Context, identity kubeobserve.CreatedContainerIdentity) *cri.ContainerStatus {
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Runtime.Timeout)
	defer cancel()
	response, err := g.runtime.ListContainers(ctx, &cri.ListContainersRequest{
		Filter: &cri.ContainerFilter{Id: identity.ContainerID, PodSandboxId: identity.SandboxID},
	})
	if err != nil || len(response.GetContainers()) != 1 {
		return nil
	}
	listed := response.GetContainers()[0]
	if listed.GetId() != identity.ContainerID || listed.GetPodSandboxId() != identity.SandboxID ||
		listed.GetMetadata().GetName() != identity.ContainerName || listed.GetMetadata().GetAttempt() != identity.Attempt {
		return nil
	}
	statusReply, err := g.runtime.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: identity.ContainerID})
	current := statusReply.GetStatus()
	if err != nil || current.GetId() != identity.ContainerID || current.GetMetadata().GetName() != identity.ContainerName ||
		current.GetMetadata().GetAttempt() != identity.Attempt || current.GetCreatedAt() != listed.GetCreatedAt() || current.GetCreatedAt() <= 0 {
		return nil
	}
	return current
}

func exactCreated(current *cri.ContainerStatus) bool {
	return current != nil && current.GetState() == cri.ContainerState_CONTAINER_CREATED && current.GetStartedAt() == 0 && current.GetFinishedAt() == 0
}

func (g *Guard) forgetSandbox(id string) {
	for container, grant := range g.starts {
		if grant.identity.SandboxID == id {
			delete(g.starts, container)
		}
	}
}

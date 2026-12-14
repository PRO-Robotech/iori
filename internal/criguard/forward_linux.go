// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"errors"
	"io"
	"math"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// The registered CRI v1 descriptors decode typed requests. Explicit routing
// leaves newly added methods closed until their effects have been classified.
func (g *Guard) forward(ctx context.Context, request any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
	if g.ctx.Err() != nil || g.failed.Load() || !g.journal.Active() {
		return nil, status.Error(codes.Unavailable, "CRI guard epoch unavailable")
	}
	switch r := request.(type) {
	case *cri.VersionRequest:
		return g.runtime.Version(ctx, r)
	case *cri.StatusRequest:
		return g.runtime.Status(ctx, r)
	case *cri.RuntimeConfigRequest:
		return g.runtime.RuntimeConfig(ctx, r)
	case *cri.PodSandboxStatusRequest:
		return g.runtime.PodSandboxStatus(ctx, r)
	case *cri.ListPodSandboxRequest:
		return g.runtime.ListPodSandbox(ctx, r)
	case *cri.ListContainersRequest:
		return g.runtime.ListContainers(ctx, r)
	case *cri.ContainerStatusRequest:
		return g.runtime.ContainerStatus(ctx, r)
	case *cri.ContainerStatsRequest:
		return g.runtime.ContainerStats(ctx, r)
	case *cri.ListContainerStatsRequest:
		return g.runtime.ListContainerStats(ctx, r)
	case *cri.PodSandboxStatsRequest:
		return g.runtime.PodSandboxStats(ctx, r)
	case *cri.ListPodSandboxStatsRequest:
		return g.runtime.ListPodSandboxStats(ctx, r)
	case *cri.ListMetricDescriptorsRequest:
		return g.runtime.ListMetricDescriptors(ctx, r)
	case *cri.ListPodSandboxMetricsRequest:
		return g.runtime.ListPodSandboxMetrics(ctx, r)
	case *cri.ExecSyncRequest:
		return g.runtime.ExecSync(ctx, r)
	case *cri.ExecRequest:
		return g.runtime.Exec(ctx, r)
	case *cri.AttachRequest:
		return g.runtime.Attach(ctx, r)
	case *cri.PortForwardRequest:
		return g.runtime.PortForward(ctx, r)
	case *cri.ListImagesRequest:
		return g.images.ListImages(ctx, r)
	case *cri.ImageStatusRequest:
		return g.images.ImageStatus(ctx, r)
	case *cri.ImageFsInfoRequest:
		return g.images.ImageFsInfo(ctx, r)
	default:
		budget, err := g.mutationBudget(request)
		if err != nil {
			return nil, err
		}
		change := func(work context.Context) (any, error) { return g.change(work, request) }
		if observation := g.jobPodCgroupLifecycle(request); observation != nil {
			return g.withLifecycleObservation(ctx, budget, change, observation)
		}
		return g.withLifecycle(ctx, budget, change)
	}
}

func (g *Guard) mutationBudget(request any) (time.Duration, error) {
	budget := g.cfg.MutationTimeout
	if stop, ok := request.(*cri.StopContainerRequest); ok {
		grace := stop.GetTimeout()
		if grace < 0 || grace > (math.MaxInt64-int64(budget))/int64(time.Second) {
			return 0, status.Error(codes.InvalidArgument, "invalid container stop grace period")
		}
		budget += time.Duration(grace) * time.Second
	}
	return budget, nil
}

func (g *Guard) change(ctx context.Context, request any) (any, error) {
	switch r := request.(type) {
	case *cri.CreateContainerRequest:
		return g.createContainer(ctx, r)
	case *cri.StartContainerRequest:
		return g.startContainer(ctx, r)
	case *cri.RunPodSandboxRequest:
		return mutate(ctx, g, r, g.runtime.RunPodSandbox)
	case *cri.StopPodSandboxRequest:
		if !containerID.MatchString(r.GetPodSandboxId()) {
			return nil, status.Error(codes.InvalidArgument, "StopPodSandbox requires a full sandbox ID")
		}
		result, err := mutate(ctx, g, r, g.runtime.StopPodSandbox)
		if err == nil || status.Code(err) == codes.NotFound {
			g.forgetSandbox(r.GetPodSandboxId())
		}
		return result, err
	case *cri.RemovePodSandboxRequest:
		if !containerID.MatchString(r.GetPodSandboxId()) {
			return nil, status.Error(codes.InvalidArgument, "RemovePodSandbox requires a full sandbox ID")
		}
		result, err := mutate(ctx, g, r, g.runtime.RemovePodSandbox)
		if err == nil || status.Code(err) == codes.NotFound {
			g.forgetSandbox(r.GetPodSandboxId())
			if g.jobPodCgroups != nil {
				_ = g.jobPodCgroups.forget(r.GetPodSandboxId())
			}
		}
		return result, err
	case *cri.StopContainerRequest:
		if !containerID.MatchString(r.GetContainerId()) {
			return nil, status.Error(codes.InvalidArgument, "StopContainer requires a full container ID")
		}
		result, err := mutate(ctx, g, r, g.runtime.StopContainer)
		if err == nil || status.Code(err) == codes.NotFound {
			delete(g.starts, r.GetContainerId())
		}
		return result, err
	case *cri.RemoveContainerRequest:
		if !containerID.MatchString(r.GetContainerId()) {
			return nil, status.Error(codes.InvalidArgument, "RemoveContainer requires a full container ID")
		}
		result, err := mutate(ctx, g, r, g.runtime.RemoveContainer)
		if err == nil || status.Code(err) == codes.NotFound {
			delete(g.starts, r.GetContainerId())
		}
		return result, err
	case *cri.UpdateContainerResourcesRequest:
		return mutate(ctx, g, r, g.runtime.UpdateContainerResources)
	case *cri.UpdatePodSandboxResourcesRequest:
		return mutate(ctx, g, r, g.runtime.UpdatePodSandboxResources)
	case *cri.UpdateRuntimeConfigRequest:
		return mutate(ctx, g, r, g.runtime.UpdateRuntimeConfig)
	case *cri.ReopenContainerLogRequest:
		return mutate(ctx, g, r, g.runtime.ReopenContainerLog)
	case *cri.CheckpointContainerRequest:
		return mutate(ctx, g, r, g.runtime.CheckpointContainer)
	case *cri.PullImageRequest:
		return mutate(ctx, g, r, g.images.PullImage)
	case *cri.RemoveImageRequest:
		return mutate(ctx, g, r, g.images.RemoveImage)
	default:
		return nil, status.Error(codes.Unimplemented, "CRI method is outside the installed runtime profile")
	}
}

func (g *Guard) GetContainerEvents(request *cri.GetEventsRequest, server cri.RuntimeService_GetContainerEventsServer) error {
	if g.ctx.Err() != nil || g.failed.Load() || !g.journal.Active() {
		return status.Error(codes.Unavailable, "CRI guard epoch unavailable")
	}
	upstream, err := g.runtime.GetContainerEvents(server.Context(), request)
	if err != nil {
		return err
	}
	for {
		event, err := upstream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := server.Send(event); err != nil {
			return err
		}
	}
}

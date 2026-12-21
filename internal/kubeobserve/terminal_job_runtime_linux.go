// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"strings"
	"time"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const terminalJobApp = "app"

// TerminalJobRuntimeObservation corroborates the retained Pod's app exit in
// the local CRI and locates the exact CREATE and terminal exec journal key.
// A manifest proof, complete Pod and process drain, and applied inputs require
// their own evidence.
type TerminalJobRuntimeObservation struct {
	Key                ManifestBirthKey
	PodResourceVersion ResourceVersion
	RequestedImage     string
	ConfigDigest       string
	SandboxCreatedAt   time.Time
	SandboxAttempt     uint32
	ContainerCreatedAt time.Time
	StartedAt          time.Time
	FinishedAt         time.Time
	ExitCode           int32
}

// TerminalJobRuntimeReader uses the private CRI socket on the installed node.
// Keep the socket in the trusted node service.
type TerminalJobRuntimeReader struct {
	runtime *RuntimeReader
	config  RuntimeConfig
	scope   ManifestBirthScope
}

func NewTerminalJobRuntimeReader(config RuntimeConfig, scope ManifestBirthScope) (*TerminalJobRuntimeReader, error) {
	if !scope.valid() || (config.Incarnation != "" && config.Incarnation != scope.RuntimeIncarnation) {
		return nil, ErrRuntimeConfig
	}
	config.Incarnation = scope.RuntimeIncarnation
	runtime, err := NewRuntimeReader(config)
	if err != nil {
		return nil, err
	}
	return &TerminalJobRuntimeReader{runtime: runtime, config: config, scope: scope}, nil
}

func (r *TerminalJobRuntimeReader) Close() error { return r.runtime.Close() }

// Observe requires a Pod and namespace UID selected independently from the
// trusted Kubernetes API. Both samples must identify the same terminated
// first attempt while the installed runtime incarnation is current. Removed
// CRI objects leave the key and exit status unavailable.
func (r *TerminalJobRuntimeReader) Observe(ctx context.Context, pod Pod, namespaceUID UID) (TerminalJobRuntimeObservation, error) {
	if r == nil || r.runtime == nil || ctx == nil || !jwsv1.ValidID(string(namespaceUID)) {
		return TerminalJobRuntimeObservation{}, ErrRuntimeConfig
	}
	id, exit, ok := selectedTerminalJobApp(pod, r.config.NodeName)
	if !ok {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	if _, err := RuntimeIncarnation(ctx, r.config); err != nil {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	first, err := r.read(ctx, pod, namespaceUID, id, exit)
	if err != nil {
		return TerminalJobRuntimeObservation{}, err
	}
	last, err := r.read(ctx, pod, namespaceUID, id, exit)
	if err != nil || first != last {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	if _, err := RuntimeIncarnation(ctx, r.config); err != nil || ctx.Err() != nil {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	return last, nil
}

func selectedTerminalJobApp(pod Pod, node string) (string, ContainerTermination, bool) {
	if pod.NodeName != node || pod.DeletionTimestamp != nil || pod.Ready == ReadyTrue ||
		!dnsSubdomain(pod.Name) || !nameform.OK(pod.Namespace) || !jwsv1.ValidJTI(string(pod.UID)) ||
		!validVersion(pod.ResourceVersion) || len(pod.ContainerStatuses) != 1 {
		return "", ContainerTermination{}, false
	}
	app := pod.ContainerStatuses[0]
	id, ok := strings.CutPrefix(app.ContainerID, containerdPrefix)
	exit := app.Termination
	if app.Name != terminalJobApp || app.Ready || app.State != ContainerTerminated || app.RestartCount != 0 ||
		!ok || !containerdID.MatchString(id) || exit == nil || exit.ContainerID != app.ContainerID ||
		exit.StartedAt == nil || exit.StartedAt.Unix() <= 0 || exit.FinishedAt == nil || exit.FinishedAt.Unix() <= 0 ||
		exit.ExitCode == nil {
		return "", ContainerTermination{}, false
	}
	code := *exit.ExitCode
	switch {
	case code == 0 && exit.Reason == "Completed" && pod.Phase == PodSucceeded:
		return id, *exit, true
	case code > 0 && code < 255 && (exit.Reason == "Error" || exit.Reason == "OOMKilled") && pod.Phase == PodFailed:
		// On the installed containerd profile 255 can also be synthesized
		// when the task exit monitor fails to obtain a status.
		return id, *exit, true
	default:
		return "", ContainerTermination{}, false
	}
}

func (r *TerminalJobRuntimeReader) read(ctx context.Context, pod Pod, namespaceUID UID, id string,
	exit ContainerTermination,
) (TerminalJobRuntimeObservation, error) {
	reply, err := r.runtime.client.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{Id: id}})
	if err != nil || len(reply.GetContainers()) != 1 {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	listed := reply.GetContainers()[0]
	key := ManifestBirthKey{Scope: r.scope, NamespaceUID: namespaceUID, PodUID: pod.UID,
		SandboxID: listed.GetPodSandboxId(), ContainerName: terminalJobApp, ContainerID: id,
		Attempt: listed.GetMetadata().GetAttempt()}
	image := listed.GetImage().GetUserSpecifiedImage()
	repo, manifest, _ := strings.Cut(image, "@")
	// ListContainers records the config ID used at CREATE in ImageRef.
	// ContainerStatus.ImageRef can name a later alias of that config.
	expected := ExpectedImageConfig{Repository: repo, ManifestDigest: manifest, ConfigDigest: listed.GetImageRef()}
	if listed.GetId() != id || listed.GetMetadata().GetName() != terminalJobApp || key.Attempt != 0 ||
		!key.valid() || key.SandboxID == id || listed.GetState() != cri.ContainerState_CONTAINER_EXITED ||
		listed.GetCreatedAt() <= 0 || image == "" || expected.reference() != image ||
		(listed.GetImageId() != "" && listed.GetImageId() != expected.ConfigDigest) {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	sandboxes, err := r.runtime.client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: key.SandboxID})
	sandbox := sandboxes.GetStatus()
	metadata := sandbox.GetMetadata()
	if err != nil || sandbox.GetId() != key.SandboxID || sandbox.GetCreatedAt() <= 0 ||
		sandbox.GetCreatedAt() > listed.GetCreatedAt() ||
		(sandbox.GetState() != cri.PodSandboxState_SANDBOX_READY && sandbox.GetState() != cri.PodSandboxState_SANDBOX_NOTREADY) ||
		metadata.GetUid() != string(pod.UID) || metadata.GetName() != pod.Name || metadata.GetNamespace() != pod.Namespace {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	statuses, err := r.runtime.client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: id})
	status := statuses.GetStatus()
	started, finished := time.Unix(0, status.GetStartedAt()).UTC(), time.Unix(0, status.GetFinishedAt()).UTC()
	// Containerd records StartedAt after Task.Start returns. A short-lived
	// task can exit before that timestamp is taken.
	if err != nil || ctx.Err() != nil || status.GetId() != id || status.GetMetadata().GetName() != terminalJobApp ||
		status.GetMetadata().GetAttempt() != key.Attempt || status.GetState() != cri.ContainerState_CONTAINER_EXITED ||
		status.GetCreatedAt() != listed.GetCreatedAt() || status.GetStartedAt() < status.GetCreatedAt() ||
		status.GetFinishedAt() < status.GetCreatedAt() || status.GetExitCode() != *exit.ExitCode || status.GetReason() != exit.Reason ||
		!exit.StartedAt.Equal(started.Truncate(time.Second)) || !exit.FinishedAt.Equal(finished.Truncate(time.Second)) ||
		(status.GetImageId() != "" && status.GetImageId() != expected.ConfigDigest) {
		return TerminalJobRuntimeObservation{}, ErrRuntimeUnavailable
	}
	return TerminalJobRuntimeObservation{
		Key: key, PodResourceVersion: pod.ResourceVersion, RequestedImage: image, ConfigDigest: expected.ConfigDigest,
		SandboxCreatedAt: time.Unix(0, sandbox.GetCreatedAt()).UTC(), SandboxAttempt: metadata.GetAttempt(),
		ContainerCreatedAt: time.Unix(0, status.GetCreatedAt()).UTC(),
		StartedAt:          started, FinishedAt: finished, ExitCode: status.GetExitCode(),
	}, nil
}

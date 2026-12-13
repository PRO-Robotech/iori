// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	terminalTestPodUID      UID = "8aad126b-15f1-4b6d-9bab-0b727c15eac0"
	terminalTestNamespaceID UID = "terminal-namespace-uid"
)

type terminalRuntimeFixture struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	calls       atomic.Int32
	list        *cri.ListContainersResponse
	sandbox     *cri.PodSandboxStatus
	container   *cri.ContainerStatus
	remove      bool
	changeNanos bool
}

func (f *terminalRuntimeFixture) ListContainers(_ context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	call := f.calls.Add(1)
	filter := req.GetFilter()
	if (call != 1 && call != 4) || filter.GetId() != testContainerID || filter.GetPodSandboxId() != "" ||
		filter.GetState() != nil || len(filter.GetLabelSelector()) != 0 {
		return nil, errors.New("unexpected CRI list request")
	}
	if call == 4 && f.remove {
		return &cri.ListContainersResponse{}, nil
	}
	return f.list, nil
}

func (f *terminalRuntimeFixture) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	call := f.calls.Add(1)
	if (call != 2 && call != 5) || req.GetPodSandboxId() != testSandboxID || req.GetVerbose() {
		return nil, errors.New("unexpected CRI sandbox request")
	}
	if f.sandbox == nil {
		return nil, status.Error(codes.NotFound, "sandbox removed")
	}
	return &cri.PodSandboxStatusResponse{Status: f.sandbox}, nil
}

func (f *terminalRuntimeFixture) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	call := f.calls.Add(1)
	if (call != 3 && call != 6) || req.GetContainerId() != testContainerID || req.GetVerbose() {
		return nil, errors.New("unexpected CRI container request")
	}
	if f.container == nil {
		return nil, status.Error(codes.NotFound, "container removed")
	}
	if call == 6 && f.changeNanos {
		// Reconstruct a reply with a different time that still matches the
		// kubelet at its second-level precision.
		changed := &cri.ContainerStatus{Id: f.container.Id, Metadata: f.container.Metadata, State: f.container.State,
			CreatedAt: f.container.CreatedAt, StartedAt: f.container.StartedAt, FinishedAt: f.container.FinishedAt + 1,
			ExitCode: f.container.ExitCode, Reason: f.container.Reason, ImageId: f.container.ImageId}
		return &cri.ContainerStatusResponse{Status: changed}, nil
	}
	return &cri.ContainerStatusResponse{Status: f.container}, nil
}

func newTerminalRuntimeFixture(t *testing.T, phase PodPhase, reason string, code int32) (*terminalRuntimeFixture, Pod) {
	t.Helper()
	created := testStartedAt.Add(-time.Second)
	// A very short task may exit just before CRI records Start.
	finished := testStartedAt.Add(-time.Millisecond)
	digest := "sha256:" + strings.Repeat("c", 64)
	image := "registry.example.test/account/worker@sha256:" + strings.Repeat("d", 64)
	f := &terminalRuntimeFixture{
		list: &cri.ListContainersResponse{Containers: []*cri.Container{{
			Id: testContainerID, PodSandboxId: testSandboxID, Metadata: &cri.ContainerMetadata{Name: "app"},
			Image: &cri.ImageSpec{UserSpecifiedImage: image}, ImageRef: digest, CreatedAt: created.UnixNano(),
			State: cri.ContainerState_CONTAINER_EXITED,
		}}},
		sandbox: &cri.PodSandboxStatus{
			Id: testSandboxID, State: cri.PodSandboxState_SANDBOX_NOTREADY, CreatedAt: created.Add(-time.Second).UnixNano(),
			Metadata: &cri.PodSandboxMetadata{Uid: string(terminalTestPodUID), Name: testCRIPod, Namespace: testCRINamespace},
		},
		container: &cri.ContainerStatus{
			Id: testContainerID, Metadata: &cri.ContainerMetadata{Name: "app"}, State: cri.ContainerState_CONTAINER_EXITED,
			CreatedAt: created.UnixNano(), StartedAt: testStartedAt.UnixNano(), FinishedAt: finished.UnixNano(),
			ExitCode: code, Reason: reason, ImageId: digest, ImageRef: "registry.example.test/another/alias:current",
		},
	}
	wire := fmt.Sprintf(`{"name":"app","containerID":%q,"ready":false,"restartCount":0,
		"state":{"terminated":{"containerID":%q,"reason":%q,"exitCode":%d,"startedAt":%q,"finishedAt":%q,
		"message":"unprojected termination message"}}}`,
		containerdPrefix+testContainerID, containerdPrefix+testContainerID, reason, code,
		testStartedAt.Format(time.RFC3339), finished.Format(time.RFC3339))
	var app ContainerStatus
	if err := json.Unmarshal([]byte(wire), &app); err != nil {
		t.Fatal(err)
	}
	return f, Pod{UID: terminalTestPodUID, Name: testCRIPod, Namespace: testCRINamespace, NodeName: testCRIHost,
		ResourceVersion: "42", Ready: ReadyFalse, Phase: phase, ContainerStatuses: []ContainerStatus{app}}
}

func openTerminalRuntimeFixture(t *testing.T, fixture *terminalRuntimeFixture) (*TerminalJobRuntimeReader, ManifestBirthScope) {
	t.Helper()
	config := serveRuntimeFixture(t, fixture)
	incarnation, err := RuntimeIncarnation(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	scope := ManifestBirthScope{InstallationID: "terminal-installation", ClusterID: "terminal-cluster",
		NodeUID: "terminal-node", RuntimeEpoch: "terminal-runtime-epoch", RuntimeIncarnation: incarnation}
	reader, err := NewTerminalJobRuntimeReader(config, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader, scope
}

func TestTerminalJobRuntimeReaderCorroboratesExit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		phase        PodPhase
		reason       string
		exit         int32
		sandboxState cri.PodSandboxState
	}{
		{"success with a stopped sandbox", PodSucceeded, "Completed", 0, cri.PodSandboxState_SANDBOX_NOTREADY},
		{"failure with a ready sandbox", PodFailed, "Error", 23, cri.PodSandboxState_SANDBOX_READY},
		{"reported OOM", PodFailed, "OOMKilled", 137, cri.PodSandboxState_SANDBOX_NOTREADY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, pod := newTerminalRuntimeFixture(t, tc.phase, tc.reason, tc.exit)
			fixture.sandbox.State = tc.sandboxState
			fixture.sandbox.Metadata.Attempt = 2
			reader, scope := openTerminalRuntimeFixture(t, fixture)
			got, err := reader.Observe(t.Context(), pod, terminalTestNamespaceID)
			want := TerminalJobRuntimeObservation{
				Key: ManifestBirthKey{Scope: scope, NamespaceUID: terminalTestNamespaceID, PodUID: pod.UID,
					SandboxID: testSandboxID, ContainerName: "app", ContainerID: testContainerID},
				PodResourceVersion: pod.ResourceVersion, RequestedImage: fixture.list.Containers[0].Image.UserSpecifiedImage,
				ConfigDigest: fixture.list.Containers[0].ImageRef, ExitCode: tc.exit,
				SandboxCreatedAt:   time.Unix(0, fixture.sandbox.CreatedAt).UTC(),
				SandboxAttempt:     2,
				ContainerCreatedAt: time.Unix(0, fixture.container.CreatedAt).UTC(),
				StartedAt:          time.Unix(0, fixture.container.StartedAt).UTC(),
				FinishedAt:         time.Unix(0, fixture.container.FinishedAt).UTC(),
			}
			if err != nil || got != want || fixture.calls.Load() != 6 {
				t.Fatalf("terminal read = %+v, %v after %d calls; want %+v", got, err, fixture.calls.Load(), want)
			}
		})
	}
}

func TestTerminalJobRuntimeReaderFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*terminalRuntimeFixture, *Pod)
	}{
		{"wrong node", func(_ *terminalRuntimeFixture, pod *Pod) { pod.NodeName = "another-node" }},
		{"pending pod", func(_ *terminalRuntimeFixture, pod *Pod) { pod.Phase = PodPending }},
		{"deleting pod", func(_ *terminalRuntimeFixture, pod *Pod) { pod.DeletionTimestamp = &testStartedAt }},
		{"phase contradicts exit", func(_ *terminalRuntimeFixture, pod *Pod) { pod.Phase = PodSucceeded }},
		{"different terminated container", func(_ *terminalRuntimeFixture, pod *Pod) {
			pod.ContainerStatuses[0].Termination.ContainerID = containerdPrefix + testSandboxID
		}},
		{"unknown exit", func(_ *terminalRuntimeFixture, pod *Pod) { pod.ContainerStatuses[0].Termination.ExitCode = nil }},
		{"ambiguous CRI exit code", func(f *terminalRuntimeFixture, pod *Pod) {
			f.container.ExitCode = 255
			pod.ContainerStatuses[0].Termination.ExitCode = &f.container.ExitCode
		}},
		{"synthetic kubelet status", func(_ *terminalRuntimeFixture, pod *Pod) {
			pod.ContainerStatuses[0].Termination.Reason = "ContainerStatusUnknown"
		}},
		{"restarted pod app", func(_ *terminalRuntimeFixture, pod *Pod) { pod.ContainerStatuses[0].RestartCount++ }},
		{"alternate CRI attempt", func(f *terminalRuntimeFixture, _ *Pod) {
			f.list.Containers[0].Metadata.Attempt = 1
			f.container.Metadata.Attempt = 1
		}},
		{"missing container list", func(f *terminalRuntimeFixture, _ *Pod) { f.list.Containers = nil }},
		{"duplicate container list", func(f *terminalRuntimeFixture, _ *Pod) {
			f.list.Containers = append(f.list.Containers, f.list.Containers[0])
		}},
		{"truncated container list ID", func(f *terminalRuntimeFixture, _ *Pod) { f.list.Containers[0].Id = testContainerID[:12] }},
		{"unknown runtime sandbox", func(f *terminalRuntimeFixture, _ *Pod) { f.list.Containers[0].PodSandboxId = "" }},
		{"foreign sandbox", func(f *terminalRuntimeFixture, _ *Pod) { f.sandbox.Metadata.Uid = "another-pod-uid" }},
		{"missing sandbox", func(f *terminalRuntimeFixture, _ *Pod) { f.sandbox = nil }},
		{"missing container status", func(f *terminalRuntimeFixture, _ *Pod) { f.container = nil }},
		{"runtime app still running", func(f *terminalRuntimeFixture, _ *Pod) { f.container.State = cri.ContainerState_CONTAINER_RUNNING }},
		{"runtime app never started", func(f *terminalRuntimeFixture, _ *Pod) { f.container.StartedAt = 0 }},
		{"runtime exit differs", func(f *terminalRuntimeFixture, _ *Pod) { f.container.ExitCode++ }},
		{"runtime exit time differs", func(f *terminalRuntimeFixture, _ *Pod) { f.container.FinishedAt += int64(time.Second) }},
		{"image config differs", func(f *terminalRuntimeFixture, _ *Pod) { f.container.ImageId = "sha256:" + strings.Repeat("e", 64) }},
		{"container removed during read", func(f *terminalRuntimeFixture, _ *Pod) { f.remove = true }},
		{"runtime status changes within same second", func(f *terminalRuntimeFixture, _ *Pod) { f.changeNanos = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, pod := newTerminalRuntimeFixture(t, PodFailed, "Error", 23)
			tc.edit(fixture, &pod)
			reader, _ := openTerminalRuntimeFixture(t, fixture)
			if got, err := reader.Observe(t.Context(), pod, terminalTestNamespaceID); !errors.Is(err, ErrRuntimeUnavailable) ||
				got != (TerminalJobRuntimeObservation{}) {
				t.Fatalf("terminal read = %+v, %v", got, err)
			}
		})
	}
}

func TestTerminalJobRuntimeReaderRequiresPinnedIncarnation(t *testing.T) {
	fixture, pod := newTerminalRuntimeFixture(t, PodSucceeded, "Completed", 0)
	config := serveRuntimeFixture(t, fixture)
	scope := ManifestBirthScope{InstallationID: "terminal-installation", ClusterID: "terminal-cluster",
		NodeUID: "terminal-node", RuntimeEpoch: "terminal-runtime-epoch"}
	if _, err := NewTerminalJobRuntimeReader(config, scope); !errors.Is(err, ErrRuntimeConfig) {
		t.Fatalf("empty runtime incarnation = %v", err)
	}
	scope.RuntimeIncarnation = "00000000-0000-0000-0000-000000000000.1.1"
	reader, err := NewTerminalJobRuntimeReader(config, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if got, err := reader.Observe(t.Context(), pod, terminalTestNamespaceID); !errors.Is(err, ErrRuntimeUnavailable) ||
		got != (TerminalJobRuntimeObservation{}) || fixture.calls.Load() != 0 {
		t.Fatalf("terminal read = %+v, %v after %d calls", got, err, fixture.calls.Load())
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	testCRIName      = "web"
	testCRIHost      = "node-one"
	testCRINamespace = "account-one"
	testCRIPod       = "workload-a"
	testCRIUID       = "pod-uid-in-test"
	testCRIListedRef = "sha256:containerd-internal-ref"
	testCRIImageRef  = "zot.example.test/tenant/web@sha256:6789"
	testCRIImageID   = "sha256:config-id-in-test"
)

var (
	testContainerID = strings.Repeat("a", 64)
	testSandboxID   = strings.Repeat("b", 64)
	testStartedAt   = time.Date(2026, 12, 4, 0, 0, 0, 987654321, time.UTC)
)

type runtimeFixture struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	list           *cri.ListContainersResponse
	sandbox        *cri.PodSandboxStatusResponse
	status         *cri.ContainerStatusResponse
	image          *cri.ImageStatusResponse
	lastStatus     *cri.ContainerStatusResponse
	imageReference string
	calls          atomic.Int32
	stalled        bool
	stalledImage   bool
}

func newRuntimeFixture() (*runtimeFixture, Pod) {
	created := testStartedAt.Add(-time.Second).UnixNano()
	meta := &cri.ContainerMetadata{Name: testCRIName, Attempt: 3}
	container := &cri.Container{
		Id: testContainerID, Metadata: meta, PodSandboxId: testSandboxID,
		CreatedAt: created, State: cri.ContainerState_CONTAINER_RUNNING, ImageRef: testCRIListedRef, ImageId: testCRIImageID,
	}
	fixture := &runtimeFixture{
		list: &cri.ListContainersResponse{Containers: []*cri.Container{container}},
		sandbox: &cri.PodSandboxStatusResponse{Status: &cri.PodSandboxStatus{
			Id: testSandboxID, Metadata: &cri.PodSandboxMetadata{Name: testCRIPod, Uid: testCRIUID, Namespace: testCRINamespace},
			State: cri.PodSandboxState_SANDBOX_READY, CreatedAt: created - 1,
		}},
		status: &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{
			Id: testContainerID, Metadata: &cri.ContainerMetadata{Name: testCRIName, Attempt: 3},
			CreatedAt: created, StartedAt: testStartedAt.UnixNano(), State: cri.ContainerState_CONTAINER_RUNNING,
			ImageRef: testCRIImageRef, ImageId: testCRIImageID,
		}},
	}
	started := testStartedAt.Truncate(time.Second)
	pod := Pod{
		UID: testCRIUID, Name: testCRIPod, Namespace: testCRINamespace, NodeName: testCRIHost, ResourceVersion: "42",
		Ready: ReadyTrue, Phase: PodRunning, ContainerStatuses: []ContainerStatus{{
			Name: testCRIName, Ready: true, State: ContainerRunning, ContainerID: containerdPrefix + testContainerID,
			RunningSince: &started, RestartCount: 1,
		}},
	}
	return fixture, pod
}

func (f *runtimeFixture) ListContainers(ctx context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	call := f.calls.Add(1)
	if (call != 1 && (f.image == nil || call != 5)) || req.GetFilter().GetId() != testContainerID || req.GetFilter().GetPodSandboxId() != "" ||
		len(req.GetFilter().GetLabelSelector()) != 0 {
		return nil, errors.New("unexpected CRI list request")
	}
	if f.stalled {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.list, nil
}

func (f *runtimeFixture) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	call := f.calls.Add(1)
	if (call != 2 && (f.image == nil || call != 6)) || req.GetPodSandboxId() != testSandboxID || req.GetVerbose() {
		return nil, errors.New("unexpected CRI sandbox request")
	}
	return f.sandbox, nil
}

func (f *runtimeFixture) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	call := f.calls.Add(1)
	if (call != 3 && (f.image == nil || call != 7)) || req.GetContainerId() != testContainerID || req.GetVerbose() {
		return nil, errors.New("unexpected CRI container request")
	}
	if call == 7 && f.lastStatus != nil {
		return f.lastStatus, nil
	}
	return f.status, nil
}

func (f *runtimeFixture) ImageStatus(ctx context.Context, req *cri.ImageStatusRequest) (*cri.ImageStatusResponse, error) {
	if f.calls.Add(1) != 4 || req.GetImage().GetImage() != f.imageReference || req.GetVerbose() {
		return nil, errors.New("unexpected CRI image request")
	}
	if f.stalledImage {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.image, nil
}

func serveRuntimeFixture(t *testing.T, fixture interface {
	cri.RuntimeServiceServer
	cri.ImageServiceServer
}) RuntimeConfig {
	t.Helper()
	dir, err := os.MkdirTemp("", "iori-cri-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "cri.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(server, fixture)
	cri.RegisterImageServiceServer(server, fixture)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return RuntimeConfig{Socket: path, NodeName: testCRIHost, PeerUID: uint32(os.Geteuid()), Timeout: time.Second}
}

func TestRuntimeReaderJoinsExactIdentity(t *testing.T) {
	fixture, pod := newRuntimeFixture()
	fixture.list.Containers[0].ImageId = ""
	fixture.status.Status.ImageId = ""
	reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	identity, err := reader.Observe(t.Context(), pod, testCRIName)
	want := RuntimeIdentity{
		PodUID: testCRIUID, ResourceVersion: "42", NodeName: testCRIHost, ContainerName: testCRIName,
		ContainerID: testContainerID, SandboxID: testSandboxID, Attempt: 3, StartedAt: testStartedAt,
		ListedImageRef: testCRIListedRef, ImageRef: testCRIImageRef,
	}
	if err != nil || identity != want || fixture.calls.Load() != 3 {
		t.Fatalf("identity %+v, calls %d, error %v", identity, fixture.calls.Load(), err)
	}
}

func TestRuntimeReaderRejectsUncertainIdentity(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*runtimeFixture, *Pod)
		calls  int32
	}{
		{"wrong_node", func(_ *runtimeFixture, pod *Pod) { pod.NodeName = "other-node" }, 0},
		{"deleting_pod", func(_ *runtimeFixture, pod *Pod) { pod.DeletionTimestamp = &testStartedAt }, 0},
		{"wrong_runtime", func(_ *runtimeFixture, pod *Pod) { pod.ContainerStatuses[0].ContainerID = "other://" + testContainerID }, 0},
		{"prefix_only", func(_ *runtimeFixture, pod *Pod) {
			pod.ContainerStatuses[0].ContainerID = containerdPrefix + testContainerID[:12]
		}, 0},
		{"missing_start", func(_ *runtimeFixture, pod *Pod) { pod.ContainerStatuses[0].RunningSince = nil }, 0},
		{"no_container", func(f *runtimeFixture, _ *Pod) { f.list.Containers = nil }, 1},
		{"duplicate_rows", func(f *runtimeFixture, _ *Pod) { f.list.Containers = append(f.list.Containers, f.list.Containers[0]) }, 1},
		{"wrong_sandbox_uid", func(f *runtimeFixture, _ *Pod) { f.sandbox.Status.Metadata.Uid = "previous-pod-uid" }, 2},
		{"unready_sandbox", func(f *runtimeFixture, _ *Pod) { f.sandbox.Status.State = cri.PodSandboxState_SANDBOX_NOTREADY }, 2},
		{"wrong_sandbox_namespace", func(f *runtimeFixture, _ *Pod) { f.sandbox.Status.Metadata.Namespace = "other-namespace" }, 2},
		{"wrong_attempt", func(f *runtimeFixture, _ *Pod) { f.status.Status.Metadata.Attempt++ }, 3},
		{"changed_start", func(f *runtimeFixture, _ *Pod) { f.status.Status.StartedAt += int64(time.Second) }, 3},
		{"exited_container", func(f *runtimeFixture, _ *Pod) { f.status.Status.State = cri.ContainerState_CONTAINER_EXITED }, 3},
		{"changed_image_id", func(f *runtimeFixture, _ *Pod) { f.status.Status.ImageId = "unrelated-config" }, 3},
		{"oversized_reply", func(f *runtimeFixture, _ *Pod) {
			f.status.Info = map[string]string{"ignored": strings.Repeat("x", maxCRIReply)}
		}, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture, pod := newRuntimeFixture()
			tt.change(fixture, &pod)
			reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			identity, err := reader.Observe(t.Context(), pod, testCRIName)
			if identity != (RuntimeIdentity{}) || !errors.Is(err, ErrRuntimeUnavailable) || fixture.calls.Load() != tt.calls {
				t.Fatalf("identity %+v, calls %d, error %v", identity, fixture.calls.Load(), err)
			}
		})
	}
}

func TestRuntimeReaderRejectsWrongSocketOrTimeout(t *testing.T) {
	for _, endpoint := range []string{"tcp://127.0.0.1:6443", "relative.sock", "/tmp/../unsafe.sock"} {
		if reader, err := NewRuntimeReader(RuntimeConfig{Socket: endpoint, NodeName: testCRIHost, Timeout: time.Second}); reader != nil || !errors.Is(err, ErrRuntimeConfig) {
			t.Fatalf("endpoint %q accepted: %v", endpoint, err)
		}
	}
	for _, wrongPeer := range []bool{false, true} {
		fixture, pod := newRuntimeFixture()
		fixture.stalled = true
		cfg := serveRuntimeFixture(t, fixture)
		cfg.Timeout = 500 * time.Millisecond
		expectedCalls := int32(1)
		if wrongPeer {
			cfg.PeerUID++
			expectedCalls = 0
		}
		reader, err := NewRuntimeReader(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reader.Close() })
		identity, err := reader.Observe(t.Context(), pod, testCRIName)
		if identity != (RuntimeIdentity{}) || !errors.Is(err, ErrRuntimeUnavailable) || fixture.calls.Load() != expectedCalls {
			t.Fatalf("wrong peer %t: identity %+v, calls %d, error %v", wrongPeer, identity, fixture.calls.Load(), err)
		}
	}
}

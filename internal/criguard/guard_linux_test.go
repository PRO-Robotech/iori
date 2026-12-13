// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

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

	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const guardTestImage = "registry.test/fixture/app"

func TestGuardRejectsStartWithoutCreateAndPreservesDefinitiveFailures(t *testing.T) {
	upstream := &guardTestRuntime{pull: func(context.Context) error {
		return status.Error(codes.InvalidArgument, "invalid pull request")
	}}
	f := newGuardTestFixture(t, upstream)
	if _, err := f.runtime.StartContainer(f.ctx, &cri.StartContainerRequest{ContainerId: strings.Repeat("a", 64)}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("StartContainer without CREATE receipt = %v, want FailedPrecondition", err)
	}
	if upstream.starts.Load() != 0 {
		t.Fatal("unattested StartContainer reached the private runtime")
	}
	if _, err := f.images.PullImage(f.ctx, guardTestPullRequest()); status.Code(err) != codes.InvalidArgument || upstream.pulls.Load() != 1 {
		t.Fatalf("definitive upstream PullImage = %v, upstream calls %d", err, upstream.pulls.Load())
	}
	if _, err := f.images.RemoveImage(f.ctx, guardTestRemoveRequest()); err != nil || upstream.removes.Load() != 1 || !f.guard.journal.Active() {
		t.Fatalf("mutation after a definitive error = %v, upstream calls %d, active %v", err, upstream.removes.Load(), f.guard.journal.Active())
	}
}

func TestGuardRetiresOnAmbiguousUpstreamMutation(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"upstream unavailable", status.Error(codes.Unavailable, "lost mutation outcome")},
		{"unclassified upstream error", errors.New("could not confirm mutation outcome")},
		{"upstream resource exhausted", status.Error(codes.ResourceExhausted, "lost bounded response")},
		{"upstream aborted", status.Error(codes.Aborted, "could not confirm mutation outcome")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			upstream := &guardTestRuntime{pull: func(context.Context) error { return tt.err }}
			f := newGuardTestFixture(t, upstream)
			if _, err := f.images.PullImage(f.ctx, guardTestPullRequest()); status.Code(err) != codes.Unavailable || upstream.pulls.Load() != 1 {
				t.Fatalf("ambiguous upstream PullImage = %v, upstream calls %d", err, upstream.pulls.Load())
			}
			if err := waitGuardTestEvent(t, f.ctx, f.done); !errors.Is(err, ErrEpochRetired) || f.guard.journal.Active() {
				t.Fatalf("retired frontend = %v, active journal %v", err, f.guard.journal.Active())
			}
			if _, err := f.images.RemoveImage(f.ctx, guardTestRemoveRequest()); status.Code(err) != codes.Unavailable || upstream.removes.Load() != 0 {
				t.Fatalf("mutation after ambiguous outcome = %v, upstream calls %d", err, upstream.removes.Load())
			}
		})
	}
}

func TestGuardKeepsMutationSerializedAfterClientCancellation(t *testing.T) {
	pulling := make(chan struct{})
	releasePull := make(chan struct{})
	upstreamCanceled := make(chan struct{}, 1)
	removed := make(chan struct{}, 1)
	var pullReturned, removeBeforePullReturned atomic.Bool
	upstream := &guardTestRuntime{
		pull: func(ctx context.Context) error {
			close(pulling)
			select {
			case <-releasePull:
				pullReturned.Store(true)
				return nil
			case <-ctx.Done():
				upstreamCanceled <- struct{}{}
				return ctx.Err()
			}
		},
		remove: func() {
			removeBeforePullReturned.Store(!pullReturned.Load())
			removed <- struct{}{}
		},
	}
	sent := make(chan struct{}, 1)
	f := newGuardTestFixture(t, upstream, grpc.WithStatsHandler(guardTestSendObserver{sent: sent}))
	pullCtx, cancelPull := context.WithCancel(f.ctx)
	defer cancelPull()
	pullDone := make(chan error, 1)
	go func() {
		_, err := f.images.PullImage(pullCtx, guardTestPullRequest())
		pullDone <- err
	}()
	waitGuardTestEvent(t, f.ctx, pulling)
	cancelPull()
	if err := waitGuardTestEvent(t, f.ctx, pullDone); status.Code(err) != codes.Canceled {
		t.Fatalf("canceled kubelet request = %v, want Canceled", err)
	}

	removeDone := make(chan error, 1)
	go func() {
		_, err := f.images.RemoveImage(f.ctx, guardTestRemoveRequest())
		removeDone <- err
	}()
	waitGuardTestEvent(t, f.ctx, sent)
	select {
	case <-upstreamCanceled:
		t.Fatal("canceling kubelet also canceled the dispatched upstream mutation")
	case <-removed:
		t.Fatal("RemoveImage reached the private runtime before PullImage returned")
	case err := <-removeDone:
		t.Fatalf("queued RemoveImage completed before PullImage returned: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(releasePull)
	if err := waitGuardTestEvent(t, f.ctx, removeDone); err != nil || removeBeforePullReturned.Load() ||
		upstream.pulls.Load() != 1 || upstream.removes.Load() != 1 || !f.guard.journal.Active() {
		t.Fatalf("serialized RemoveImage = %v, called before Pull reply %v, pulls %d, removes %d, active %v", err,
			removeBeforePullReturned.Load(), upstream.pulls.Load(), upstream.removes.Load(), f.guard.journal.Active())
	}
}

func TestGuardCannotReuseRuntimeIncarnationAfterClose(t *testing.T) {
	f := newGuardTestFixture(t, &guardTestRuntime{})
	config := f.config
	config.Scope.RuntimeEpoch = "different-fixture-epoch"
	config.JournalDirectory = filepath.Join(filepath.Dir(config.JournalDirectory), "alternate-state")
	if err := os.Mkdir(config.JournalDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	assertRuntimeEpochRetired(t, f.ctx, config)
	if err := f.guard.Close(); err != nil {
		t.Fatal(err)
	}
	waitGuardTestEvent(t, f.ctx, f.done)
	assertRuntimeEpochRetired(t, f.ctx, config)
}

func assertRuntimeEpochRetired(t *testing.T, ctx context.Context, config Config) {
	t.Helper()
	second, err := New(ctx, config)
	if second != nil {
		_ = second.Close()
	}
	if second != nil || !errors.Is(err, ErrEpochRetired) {
		t.Fatalf("same runtime reopened under a different epoch: %v", err)
	}
}

func TestGuardRequiresFullStopIDAndPreservesKubeletGrace(t *testing.T) {
	deadlines := make(chan time.Duration, 1)
	f := newGuardTestFixture(t, &guardTestRuntime{stop: func(ctx context.Context) {
		deadline, _ := ctx.Deadline()
		deadlines <- time.Until(deadline)
	}})
	if _, err := f.runtime.StopContainer(f.ctx, &cri.StopContainerRequest{ContainerId: "ab", Timeout: 180}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("StopContainer with abbreviated ID = %v", err)
	}
	select {
	case <-deadlines:
		t.Fatal("abbreviated ID reached the backend")
	default:
	}
	if _, err := f.runtime.StopContainer(f.ctx, &cri.StopContainerRequest{ContainerId: strings.Repeat("a", 64), Timeout: 180}); err != nil {
		t.Fatalf("StopContainer with valid grace = %v", err)
	}
	if deadline := waitGuardTestEvent(t, f.ctx, deadlines); deadline < 180*time.Second || deadline > 186*time.Second {
		t.Fatalf("backend stop deadline = %v, expected grace plus base timeout", deadline)
	}
}

type guardTestRuntime struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	pull    func(context.Context) error
	remove  func()
	stop    func(context.Context)
	starts  atomic.Int32
	pulls   atomic.Int32
	removes atomic.Int32
}

func (*guardTestRuntime) Version(context.Context, *cri.VersionRequest) (*cri.VersionResponse, error) {
	return &cri.VersionResponse{RuntimeName: "containerd-guard-fixture", RuntimeApiVersion: "v1"}, nil
}

func (r *guardTestRuntime) StartContainer(context.Context, *cri.StartContainerRequest) (*cri.StartContainerResponse, error) {
	r.starts.Add(1)
	return &cri.StartContainerResponse{}, nil
}

func (r *guardTestRuntime) StopContainer(ctx context.Context, _ *cri.StopContainerRequest) (*cri.StopContainerResponse, error) {
	if r.stop != nil {
		r.stop(ctx)
	}
	return &cri.StopContainerResponse{}, nil
}

func (r *guardTestRuntime) PullImage(ctx context.Context, request *cri.PullImageRequest) (*cri.PullImageResponse, error) {
	r.pulls.Add(1)
	if request.GetImage().GetImage() != guardTestImage {
		return nil, status.Error(codes.InvalidArgument, "unexpected fixture PullImage request")
	}
	if r.pull != nil {
		if err := r.pull(ctx); err != nil {
			return nil, err
		}
	}
	return &cri.PullImageResponse{ImageRef: guardTestImage}, nil
}

func (r *guardTestRuntime) RemoveImage(_ context.Context, request *cri.RemoveImageRequest) (*cri.RemoveImageResponse, error) {
	r.removes.Add(1)
	if request.GetImage().GetImage() != guardTestImage {
		return nil, status.Error(codes.InvalidArgument, "unexpected fixture RemoveImage request")
	}
	if r.remove != nil {
		r.remove()
	}
	return &cri.RemoveImageResponse{}, nil
}

func guardTestPullRequest() *cri.PullImageRequest {
	return &cri.PullImageRequest{Image: &cri.ImageSpec{Image: guardTestImage}}
}

func guardTestRemoveRequest() *cri.RemoveImageRequest {
	return &cri.RemoveImageRequest{Image: &cri.ImageSpec{Image: guardTestImage}}
}

type guardTestDenyCreate struct{}

func (guardTestDenyCreate) ResolveCreate(context.Context, *cri.CreateContainerRequest, *cri.PodSandboxMetadata) (CreateDecision, error) {
	return CreateDecision{}, ErrCreateDenied
}

type guardTestFixture struct {
	ctx     context.Context
	guard   *Guard
	config  Config
	done    <-chan error
	runtime cri.RuntimeServiceClient
	images  cri.ImageServiceClient
}

type guardTestBackend interface {
	cri.RuntimeServiceServer
	cri.ImageServiceServer
}

func newGuardTestFixture(t *testing.T, upstream *guardTestRuntime, options ...grpc.DialOption) guardTestFixture {
	t.Helper()
	return newGuardTestFixtureForClass(t, upstream, "", nil, options...)
}

func newGuardTestFixtureForClass(t *testing.T, upstream guardTestBackend, runtimeClass string, taskServer tasks.TasksServer, options ...grpc.DialOption) guardTestFixture {
	t.Helper()
	return newGuardTestFixtureWithSetup(t, upstream, runtimeClass, taskServer, nil, nil, options...)
}

func newGuardTestFixtureWithSetup(t *testing.T, upstream guardTestBackend, runtimeClass string, taskServer tasks.TasksServer,
	configure func(*Config), setup func(*Guard), options ...grpc.DialOption,
) guardTestFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	root, err := os.MkdirTemp("", "iori-crig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	for _, name := range []string{"backend", "frontend", "state"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	backendPath := filepath.Join(root, "backend", "cri.sock")
	backend, err := net.Listen("unix", backendPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	server := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(server, upstream)
	cri.RegisterImageServiceServer(server, upstream)
	if taskServer != nil {
		tasks.RegisterTasksServer(server, taskServer)
	}
	go func() { _ = server.Serve(backend) }()
	t.Cleanup(server.Stop)
	uid := uint32(os.Geteuid())
	runtime := kubeobserve.RuntimeConfig{Socket: backendPath, PeerUID: uid, NodeName: "fixture-node", Timeout: 2 * time.Second}
	runtime.Incarnation, err = kubeobserve.RuntimeIncarnation(ctx, runtime)
	if err != nil {
		t.Fatalf("read fake runtime kernel identity: %v", err)
	}
	config := Config{Runtime: runtime, PodPolicy: guardTestDenyCreate{}, MutationTimeout: 5 * time.Second, ExecRuntimeClass: runtimeClass,
		JournalDirectory: filepath.Join(root, "state"), Scope: kubeobserve.ManifestBirthScope{InstallationID: "fixture-install",
			ClusterID: "fixture-cluster", NodeUID: "fixture-node-uid", RuntimeEpoch: "fixture-epoch", RuntimeIncarnation: runtime.Incarnation}}
	if configure != nil {
		configure(&config)
	}
	guard, err := New(ctx, config)
	if err != nil {
		t.Fatalf("start guard with a private runtime: %v", err)
	}
	t.Cleanup(func() { _ = guard.Close() })
	if setup != nil {
		setup(guard)
	}
	frontendPath := filepath.Join(root, "frontend", "cri.sock")
	frontend, err := ListenUnix(frontendPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = frontend.Close() })
	done := make(chan error, 1)
	go func() { done <- guard.Serve(frontend) }()
	options = append(options, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", frontendPath)
		}))
	conn, err := grpc.NewClient("passthrough:///iori-guard-frontend-fixture", options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	runtimeClient := cri.NewRuntimeServiceClient(conn)
	if version, err := runtimeClient.Version(ctx, &cri.VersionRequest{}); err != nil || version.GetRuntimeName() != "containerd-guard-fixture" {
		t.Fatalf("open typed CRI through guard frontend: %v, %v", version, err)
	}
	return guardTestFixture{ctx: ctx, guard: guard, config: config, done: done, runtime: runtimeClient, images: cri.NewImageServiceClient(conn)}
}

type guardTestRemoveRPCKey struct{}

type guardTestSendObserver struct{ sent chan<- struct{} }

func (s guardTestSendObserver) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	if info.FullMethodName == cri.ImageService_RemoveImage_FullMethodName {
		return context.WithValue(ctx, guardTestRemoveRPCKey{}, true)
	}
	return ctx
}

func (s guardTestSendObserver) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if _, sent := event.(*stats.OutPayload); sent && ctx.Value(guardTestRemoveRPCKey{}) == true {
		select {
		case s.sent <- struct{}{}:
		default:
		}
	}
}

func (guardTestSendObserver) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}

func (guardTestSendObserver) HandleConn(context.Context, stats.ConnStats) {}

func waitGuardTestEvent[T any](t *testing.T, ctx context.Context, event <-chan T) T {
	t.Helper()
	select {
	case value := <-event:
		return value
	case <-ctx.Done():
		t.Fatalf("timed out waiting for runtime fixture: %v", ctx.Err())
		var zero T
		return zero
	}
}

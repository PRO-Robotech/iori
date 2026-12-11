// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	content "github.com/containerd/containerd/api/services/content/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestContainerdMetadataReadsPinnedPlatformManifestAndConfig(t *testing.T) {
	for _, kind := range []string{containerdOCIManifest, containerdDockerManifest} {
		t.Run(kind, func(t *testing.T) {
			fixture := newContainerdMetadataFixture(kind)
			reader, err := NewContainerdMetadataReader(serveContainerdMetadataFixture(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
				containerdNamespaceHeader, "other", "containerd-lease", "untrusted-lease", "x-untrusted", "forwarded"))
			got, err := reader.Observe(ctx, fixture.runtime, fixture.expected)
			want := ContainerdMetadataObservation{
				ContainerID: testContainerID, SandboxID: testSandboxID, ImageReference: fixture.expected.reference(),
				ManifestDigest: fixture.expected.ManifestDigest, ConfigDigest: fixture.expected.ConfigDigest,
				ManifestMediaType: kind, ManifestSize: int64(len(fixture.manifest)),
				ConfigMediaType: containerdConfigMediaType(kind), ContainerCreatedAt: fixture.container.GetCreatedAt().AsTime(),
				ContainerUpdatedAt: fixture.container.GetUpdatedAt().AsTime(), ImageCreatedAt: fixture.image.GetCreatedAt().AsTime(),
				ImageUpdatedAt: fixture.image.GetUpdatedAt().AsTime(),
			}
			if err != nil || got != want || fixture.calls.Load() != 6 {
				t.Fatalf("observation = %+v, calls = %d, error = %v", got, fixture.calls.Load(), err)
			}
		})
	}
}

func TestContainerdMetadataRejectsUnconfirmedNativeRecords(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*containerdMetadataFixture)
		calls  int32
	}{
		{"foreign node", func(f *containerdMetadataFixture) { f.runtime.NodeName = "different-node" }, 0},
		{"container ID prefix", func(f *containerdMetadataFixture) { f.runtime.ContainerID = testContainerID[:12] }, 0},
		{"native container has a different ID", func(f *containerdMetadataFixture) { f.container.ID = strings.Repeat("8", 64) }, 1},
		{"native container has a different sandbox", func(f *containerdMetadataFixture) { f.container.Sandbox = strings.Repeat("7", 64) }, 1},
		{"same config but wrong selected manifest", func(f *containerdMetadataFixture) {
			f.container.Image = f.expected.Repository + "@sha256:" + strings.Repeat("3", 64)
		}, 1},
		{"native container missing creation time", func(f *containerdMetadataFixture) { f.container.CreatedAt = nil }, 1},
		{"native image metadata has an unrelated name", func(f *containerdMetadataFixture) { f.image.Name += "-other" }, 2},
		{"native image metadata has an unrelated target", func(f *containerdMetadataFixture) {
			f.image.Target.Digest = "sha256:" + strings.Repeat("5", 64)
		}, 2},
		{"native target is an index", func(f *containerdMetadataFixture) {
			f.image.Target.MediaType = "application/vnd.oci.image.index.v1+json"
		}, 2},
		{"manifest target exceeds the byte bound", func(f *containerdMetadataFixture) { f.image.Target.Size = maxContainerdBlobBytes + 1 }, 2},
		{"manifest stream has a gap", func(f *containerdMetadataFixture) {
			f.mutateManifestStream = func(chunks []*content.ReadContentResponse) []*content.ReadContentResponse {
				chunks[1].Offset++
				return chunks
			}
		}, 3},
		{"manifest stream ended early", func(f *containerdMetadataFixture) {
			f.mutateManifestStream = func(chunks []*content.ReadContentResponse) []*content.ReadContentResponse { return chunks[:1] }
		}, 3},
		{"manifest stream extends past declared size", func(f *containerdMetadataFixture) {
			f.mutateManifestStream = func(chunks []*content.ReadContentResponse) []*content.ReadContentResponse {
				return append(chunks, &content.ReadContentResponse{Offset: int64(len(f.manifest)), Data: []byte("x")})
			}
		}, 3},
		{"manifest bytes fail digest validation", func(f *containerdMetadataFixture) { f.manifest[0] = '[' }, 3},
		{"manifest config digest does not match expected", func(f *containerdMetadataFixture) {
			f.setManifest(containerdOCIManifest, fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":%q,"digest":"sha256:%s","size":1},"layers":[]}`,
				containerdConfigMediaType(containerdOCIManifest), strings.Repeat("8", 64)))
		}, 3},
		{"manifest documents a different media type", func(f *containerdMetadataFixture) {
			f.setManifest(containerdOCIManifest, strings.Replace(string(f.manifest), containerdOCIManifest, containerdDockerManifest, 1))
		}, 3},
		{"manifest gives config wrong media type", func(f *containerdMetadataFixture) {
			f.setManifest(containerdOCIManifest, strings.Replace(string(f.manifest), containerdConfigMediaType(containerdOCIManifest),
				containerdConfigMediaType(containerdDockerManifest), 1))
		}, 3},
		{"manifest duplicates its config field", func(f *containerdMetadataFixture) {
			f.setManifest(containerdOCIManifest, strings.Replace(string(f.manifest), `"config":`, `"config":{},"config":`, 1))
		}, 3},
		{"config bytes fail digest validation", func(f *containerdMetadataFixture) { f.config[0] = '[' }, 4},
		{"image metadata changed during read", func(f *containerdMetadataFixture) {
			f.imageAgain = proto.CloneOf(f.image)
			f.imageAgain.UpdatedAt = timestamppb.New(f.image.UpdatedAt.AsTime().Add(time.Second))
		}, 5},
		{"container metadata changed during read", func(f *containerdMetadataFixture) {
			f.containerAgain = proto.CloneOf(f.container)
			f.containerAgain.UpdatedAt = timestamppb.New(f.container.UpdatedAt.AsTime().Add(time.Second))
		}, 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newContainerdMetadataFixture(containerdOCIManifest)
			test.change(fixture)
			reader, err := NewContainerdMetadataReader(serveContainerdMetadataFixture(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			got, err := reader.Observe(t.Context(), fixture.runtime, fixture.expected)
			if !errors.Is(err, ErrRuntimeUnavailable) || got != (ContainerdMetadataObservation{}) || fixture.calls.Load() != test.calls {
				t.Fatalf("observation = %+v, calls = %d, want %d, error = %v", got, fixture.calls.Load(), test.calls, err)
			}
		})
	}
}

func TestContainerdMetadataPinsPeerAndDeadline(t *testing.T) {
	t.Run("wrong Unix peer", func(t *testing.T) {
		fixture := newContainerdMetadataFixture(containerdOCIManifest)
		cfg := serveContainerdMetadataFixture(t, fixture)
		cfg.PeerUID ^= 1
		reader, err := NewContainerdMetadataReader(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reader.Close() })
		got, err := reader.Observe(t.Context(), fixture.runtime, fixture.expected)
		if !errors.Is(err, ErrRuntimeUnavailable) || got != (ContainerdMetadataObservation{}) || fixture.calls.Load() != 0 {
			t.Fatalf("observation = %+v, calls = %d, error = %v", got, fixture.calls.Load(), err)
		}
	})
	t.Run("content stream exceeds caller deadline", func(t *testing.T) {
		fixture := newContainerdMetadataFixture(containerdOCIManifest)
		fixture.stall = true
		reader, err := NewContainerdMetadataReader(serveContainerdMetadataFixture(t, fixture))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reader.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		wantDeadline, _ := ctx.Deadline()
		var readDeadline time.Time
		stream := &containerdMetadataDeadlineStream{}
		readContent := reader.readContent
		reader.readContent = func(ctx context.Context, req *content.ReadContentRequest, opts ...grpc.CallOption) (content.Content_ReadClient, error) {
			readDeadline, _ = ctx.Deadline()
			client, err := readContent(ctx, req, opts...)
			if err != nil {
				return nil, err
			}
			stream.Content_ReadClient = client
			return stream, nil
		}
		got, err := reader.Observe(ctx, fixture.runtime, fixture.expected)
		if !errors.Is(err, ErrRuntimeUnavailable) || got != (ContainerdMetadataObservation{}) || fixture.calls.Load() != 3 {
			t.Fatalf("observation = %+v, calls = %d, error = %v", got, fixture.calls.Load(), err)
		}
		// gRPC and the caller can observe the same deadline in different orders.
		if !readDeadline.Equal(wantDeadline) || status.Code(stream.recvErr) != codes.DeadlineExceeded {
			t.Fatalf("content deadline = %v, want %v, receive error = %v", readDeadline, wantDeadline, stream.recvErr)
		}
	})
}

type containerdMetadataDeadlineStream struct {
	content.Content_ReadClient
	recvErr error
}

func (s *containerdMetadataDeadlineStream) Recv() (*content.ReadContentResponse, error) {
	reply, err := s.Content_ReadClient.Recv()
	s.recvErr = err
	return reply, err
}

func TestContainerdMetadataObservesTheExactCreatedContainerBeforeTaskCreation(t *testing.T) {
	for _, test := range []struct {
		name        string
		change      func(*containerdMetadataFixture, *CreatedContainerIdentity)
		wantErr     error
		nativeReads int32
	}{
		{name: "exact pending Pod and Created attempt", nativeReads: 6},
		{name: "container ID prefix", change: func(_ *containerdMetadataFixture, key *CreatedContainerIdentity) {
			key.ContainerID = key.ContainerID[:12]
		}, wantErr: ErrRuntimeUnavailable},
		{name: "another attempt", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.current.Metadata.Attempt++
		}, wantErr: ErrRuntimeUnavailable},
		{name: "foreign sandbox Pod UID", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.sandbox.Metadata.Uid = "previous-pod-uid"
		}, wantErr: ErrRuntimeUnavailable},
		{name: "CRI records a different config", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.listed.ImageRef = "sha256:" + strings.Repeat("5", 64)
		}, wantErr: ErrRuntimeUnavailable},
		{name: "CRI Created includes a start time", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.current.StartedAt = testStartedAt.UnixNano()
		}, wantErr: ErrRuntimeUnavailable},
		{name: "native task already exists", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.taskCodes[0] = codes.OK
		}, wantErr: ErrRuntimeUnavailable},
		{name: "native task query failed", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.taskCodes[0] = codes.Unavailable
		}, wantErr: ErrRuntimeUnavailable},
		{name: "runtime starts during verification", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.last = proto.CloneOf(f.created.current)
			f.created.last.State = cri.ContainerState_CONTAINER_RUNNING
		}, wantErr: ErrRuntimeUnavailable, nativeReads: 6},
		{name: "native task appears during verification", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.created.taskCodes[1] = codes.OK
		}, wantErr: ErrRuntimeUnavailable, nativeReads: 6},
		{name: "native creation is after reported CRI creation", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			f.container.CreatedAt = timestamppb.New(time.Unix(0, f.created.current.CreatedAt).Add(time.Nanosecond))
			f.container.UpdatedAt = f.container.CreatedAt
		}, wantErr: ErrRuntimeUnavailable, nativeReads: 1},
		{name: "another manifest shares the approved OCI config", change: func(f *containerdMetadataFixture, _ *CreatedContainerIdentity) {
			requested := f.expected
			f.setManifest(containerdOCIManifest, strings.Replace(string(f.manifest), `"layers":[]`,
				`"layers":[],"annotations":{"org.opencontainers.image.title":"other-manifest"}`, 1))
			f.expected = requested
		}, wantErr: ErrRuntimeUnavailable, nativeReads: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, key := newCreatedContainerdMetadataFixture()
			if test.change != nil {
				test.change(fixture, &key)
			}
			cfg := serveContainerdMetadataFixture(t, fixture)
			var err error
			cfg.Incarnation, err = RuntimeIncarnation(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := NewContainerdMetadataReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs(
				containerdNamespaceHeader, "other", "containerd-lease", "untrusted-lease", "x-untrusted", "forwarded"))
			got, err := reader.ObserveCreated(ctx, key, fixture.expected)
			if !errors.Is(err, test.wantErr) || fixture.calls.Load() != test.nativeReads {
				t.Fatalf("observation = %+v, native reads = %d, error = %v", got, fixture.calls.Load(), err)
			}
			if test.wantErr != nil {
				if got != (ContainerdMetadataObservation{}) {
					t.Fatalf("unverified observation = %+v", got)
				}
				return
			}
			if got.ContainerID != key.ContainerID || got.SandboxID != key.SandboxID || got.ImageReference != fixture.expected.reference() ||
				got.ManifestDigest != fixture.expected.ManifestDigest || got.ConfigDigest != fixture.expected.ConfigDigest ||
				got.ManifestMediaType != containerdOCIManifest || got.ManifestSize != int64(len(fixture.manifest)) ||
				!got.ContainerCreatedAt.Equal(fixture.container.CreatedAt.AsTime()) || fixture.created.taskCalls.Load() != 2 {
				t.Fatalf("observation = %+v, task reads = %d", got, fixture.created.taskCalls.Load())
			}
		})
	}
}

func TestContainerdMetadataCreatedRequiresPinnedIncarnation(t *testing.T) {
	fixture, key := newCreatedContainerdMetadataFixture()
	reader, err := NewContainerdMetadataReader(serveContainerdMetadataFixture(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	got, err := reader.ObserveCreated(t.Context(), key, fixture.expected)
	if !errors.Is(err, ErrRuntimeConfig) || got != (ContainerdMetadataObservation{}) || fixture.calls.Load() != 0 {
		t.Fatalf("unbound runtime observation = %+v, error = %v", got, err)
	}
}

type containerdMetadataFixture struct {
	runtime              RuntimeIdentity
	expected             ExpectedImageConfig
	created              *metadataFixtureCreated
	manifest, config     []byte
	container            *containers.Container
	containerAgain       *containers.Container
	image                *images.Image
	imageAgain           *images.Image
	mutateManifestStream func([]*content.ReadContentResponse) []*content.ReadContentResponse
	stall                bool
	calls                atomic.Int32
}

func newContainerdMetadataFixture(mediaType string) *containerdMetadataFixture {
	config := []byte(`{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`)
	created := testStartedAt.Add(-time.Second)
	fixture := &containerdMetadataFixture{
		runtime: RuntimeIdentity{
			NodeName: testCRIHost, ContainerID: testContainerID, SandboxID: testSandboxID, StartedAt: testStartedAt,
			ListedImageRef: containerdDigest(config),
		},
		expected: ExpectedImageConfig{Repository: "zot.example.test/tenant/web", ConfigDigest: containerdDigest(config)},
		config:   config,
		container: &containers.Container{
			ID: testContainerID, Sandbox: testSandboxID,
			CreatedAt: timestamppb.New(created), UpdatedAt: timestamppb.New(created),
		},
		image: &images.Image{
			CreatedAt: timestamppb.New(created.Add(-time.Hour)), UpdatedAt: timestamppb.New(created.Add(-time.Minute)),
		},
	}
	fixture.setManifest(mediaType, fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[]}`,
		mediaType, containerdConfigMediaType(mediaType), fixture.expected.ConfigDigest, len(config)))
	return fixture
}

func (f *containerdMetadataFixture) setManifest(mediaType, manifest string) {
	f.manifest = []byte(manifest)
	f.expected.ManifestDigest = containerdDigest(f.manifest)
	f.runtime.RequestedImage = f.expected.reference()
	f.container.Image = f.expected.reference()
	f.image.Name = f.expected.reference()
	f.image.Target = &types.Descriptor{Digest: f.expected.ManifestDigest, MediaType: mediaType, Size: int64(len(f.manifest))}
}

type metadataFixtureCreated struct {
	cri.UnimplementedRuntimeServiceServer
	listed        *cri.Container
	sandbox       *cri.PodSandboxStatus
	current, last *cri.ContainerStatus
	taskCodes     [2]codes.Code
	statusCalls   atomic.Int32
	taskCalls     atomic.Int32
}

func newCreatedContainerdMetadataFixture() (*containerdMetadataFixture, CreatedContainerIdentity) {
	fixture := newContainerdMetadataFixture(containerdOCIManifest)
	runtime, pod := newRuntimeFixture()
	pod.Phase = PodPending
	pod.Ready = ReadyFalse
	pod.ContainerStatuses = nil
	listed := runtime.list.GetContainers()[0]
	listed.State = cri.ContainerState_CONTAINER_CREATED
	listed.Image = &cri.ImageSpec{Image: fixture.expected.ConfigDigest, UserSpecifiedImage: fixture.expected.reference()}
	listed.ImageRef = fixture.expected.ConfigDigest
	listed.ImageId = ""
	// The stock backend records its CRI creation time after native Create.
	listed.CreatedAt = fixture.container.GetCreatedAt().AsTime().Add(time.Microsecond).UnixNano()
	current := runtime.status.GetStatus()
	current.State = cri.ContainerState_CONTAINER_CREATED
	current.CreatedAt = listed.CreatedAt
	current.StartedAt = 0
	current.ImageId = ""
	fixture.created = &metadataFixtureCreated{
		listed: listed, sandbox: runtime.sandbox.GetStatus(), current: current,
		taskCodes: [2]codes.Code{codes.NotFound, codes.NotFound},
	}
	return fixture, CreatedContainerIdentity{
		Pod: pod, ContainerID: testContainerID, SandboxID: testSandboxID, ContainerName: testCRIName, Attempt: current.Metadata.Attempt,
	}
}

func (f *metadataFixtureCreated) ListContainers(ctx context.Context, req *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if req.GetFilter().GetId() != testContainerID || len(md.Get(containerdNamespaceHeader)) != 0 ||
		len(md.Get("containerd-lease")) != 0 || len(md.Get("x-untrusted")) != 0 {
		return nil, errors.New("unexpected created container list request")
	}
	return &cri.ListContainersResponse{Containers: []*cri.Container{f.listed}}, nil
}

func (f *metadataFixtureCreated) PodSandboxStatus(_ context.Context, req *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if req.GetPodSandboxId() != testSandboxID || req.GetVerbose() {
		return nil, errors.New("unexpected created sandbox status request")
	}
	return &cri.PodSandboxStatusResponse{Status: f.sandbox}, nil
}

func (f *metadataFixtureCreated) ContainerStatus(_ context.Context, req *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if req.GetContainerId() != testContainerID || req.GetVerbose() {
		return nil, errors.New("unexpected created container status request")
	}
	if f.statusCalls.Add(1) == 2 && f.last != nil {
		return &cri.ContainerStatusResponse{Status: f.last}, nil
	}
	return &cri.ContainerStatusResponse{Status: f.current}, nil
}

type metadataFixtureTasks struct {
	tasks.UnimplementedTasksServer
	*metadataFixtureCreated
}

func (f metadataFixtureTasks) Get(ctx context.Context, req *tasks.GetRequest) (*tasks.GetResponse, error) {
	i := f.taskCalls.Add(1) - 1
	if req.GetContainerID() != testContainerID || !containerdMetadataFixtureScope(ctx) || int(i) >= len(f.taskCodes) {
		return nil, errors.New("unexpected created container task request")
	}
	if code := f.taskCodes[i]; code != codes.OK {
		return nil, status.Error(code, "task query result")
	}
	return &tasks.GetResponse{}, nil
}

func containerdMetadataFixtureScope(ctx context.Context) bool {
	md, _ := metadata.FromIncomingContext(ctx)
	return slices.Equal(md.Get(containerdNamespaceHeader), []string{containerdKubernetesNamespace}) &&
		len(md.Get("containerd-lease")) == 0 && len(md.Get("x-untrusted")) == 0
}

type metadataFixtureContainers struct {
	containers.UnimplementedContainersServer
	*containerdMetadataFixture
}

func (f metadataFixtureContainers) Get(ctx context.Context, req *containers.GetContainerRequest) (*containers.GetContainerResponse, error) {
	call := f.calls.Add(1)
	if (call != 1 && call != 6) || req.GetID() != testContainerID || !containerdMetadataFixtureScope(ctx) {
		return nil, errors.New("unexpected native container request")
	}
	if call == 6 && f.containerAgain != nil {
		return &containers.GetContainerResponse{Container: f.containerAgain}, nil
	}
	return &containers.GetContainerResponse{Container: f.container}, nil
}

type metadataFixtureImages struct {
	images.UnimplementedImagesServer
	*containerdMetadataFixture
}

func (f metadataFixtureImages) Get(ctx context.Context, req *images.GetImageRequest) (*images.GetImageResponse, error) {
	call := f.calls.Add(1)
	if (call != 2 && call != 5) || req.GetName() != f.expected.reference() || !containerdMetadataFixtureScope(ctx) {
		return nil, errors.New("unexpected native image request")
	}
	if call == 5 && f.imageAgain != nil {
		return &images.GetImageResponse{Image: f.imageAgain}, nil
	}
	return &images.GetImageResponse{Image: f.image}, nil
}

type metadataFixtureContent struct {
	content.UnimplementedContentServer
	*containerdMetadataFixture
}

func (f metadataFixtureContent) Read(req *content.ReadContentRequest, stream content.Content_ReadServer) error {
	call := f.calls.Add(1)
	if (call != 3 && call != 4) || req.GetOffset() != 0 || !containerdMetadataFixtureScope(stream.Context()) {
		return errors.New("unexpected native content request")
	}
	raw, digest := f.manifest, f.expected.ManifestDigest
	if call == 4 {
		raw, digest = f.config, f.expected.ConfigDigest
	}
	if req.GetDigest() != digest || req.GetSize() != int64(len(raw))+1 {
		return errors.New("content request escaped the expected descriptor")
	}
	if f.stall {
		<-stream.Context().Done()
		return stream.Context().Err()
	}
	split := len(raw) / 2
	chunks := []*content.ReadContentResponse{{Data: raw[:split]}, {Offset: int64(split), Data: raw[split:]}}
	if call == 3 && f.mutateManifestStream != nil {
		chunks = f.mutateManifestStream(chunks)
	}
	for _, chunk := range chunks {
		if err := stream.Send(chunk); err != nil {
			return err
		}
	}
	return nil
}

func serveContainerdMetadataFixture(t *testing.T, fixture *containerdMetadataFixture) RuntimeConfig {
	t.Helper()
	dir, err := os.MkdirTemp("", "iori-containerd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "runtime.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	containers.RegisterContainersServer(server, metadataFixtureContainers{containerdMetadataFixture: fixture})
	images.RegisterImagesServer(server, metadataFixtureImages{containerdMetadataFixture: fixture})
	content.RegisterContentServer(server, metadataFixtureContent{containerdMetadataFixture: fixture})
	if fixture.created != nil {
		cri.RegisterRuntimeServiceServer(server, fixture.created)
		tasks.RegisterTasksServer(server, metadataFixtureTasks{metadataFixtureCreated: fixture.created})
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return RuntimeConfig{Socket: path, NodeName: testCRIHost, PeerUID: uint32(os.Geteuid()), Timeout: time.Second}
}

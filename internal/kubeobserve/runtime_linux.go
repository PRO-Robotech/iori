// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	containerdPrefix = "containerd://"
	maxCRIReply      = 1 << 20
)

var (
	ErrRuntimeConfig      = errors.New("invalid local container runtime reader configuration")
	ErrRuntimeUnavailable = errors.New("local container runtime identity unavailable")
	containerdID          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// RuntimeConfig binds the observation to an installed containerd Unix socket
// and the canonical node name from that installation. PeerUID defaults to root.
type RuntimeConfig struct {
	Socket      string
	NodeName    string
	PeerUID     uint32
	Timeout     time.Duration
	Incarnation string // Optional kernel identity of the installed runtime process.
}

// RuntimeIdentity joins an observed Pod to one locally running container. Image
// identifiers are opaque runtime metadata. This is a point read, not a proof
// of OCI manifest provenance, admission, launch arguments, or Vault consumption.
type RuntimeIdentity struct {
	PodUID          UID
	NamespaceUID    UID // Populated by SandboxRelay from the trusted Kubernetes read.
	ResourceVersion ResourceVersion
	NodeName        string
	ContainerName   string
	ContainerID     string
	SandboxID       string
	Attempt         uint32
	StartedAt       time.Time
	ListedImageRef  string
	RequestedImage  string
	ImageRef        string
	ImageID         string
	podNetwork      bool
}

type runtimeReadAPI interface {
	ListContainers(context.Context, *cri.ListContainersRequest, ...grpc.CallOption) (*cri.ListContainersResponse, error)
	PodSandboxStatus(context.Context, *cri.PodSandboxStatusRequest, ...grpc.CallOption) (*cri.PodSandboxStatusResponse, error)
	ContainerStatus(context.Context, *cri.ContainerStatusRequest, ...grpc.CallOption) (*cri.ContainerStatusResponse, error)
}

// RuntimeReader performs three read-only CRI v1 calls on the trusted node.
// The CRI socket stays inside the node service that owns this reader.
type RuntimeReader struct {
	connection *grpc.ClientConn
	client     runtimeReadAPI
	images     cri.ImageServiceClient
	nodeName   string
	timeout    time.Duration
}

func NewRuntimeReader(cfg RuntimeConfig) (*RuntimeReader, error) {
	if !filepath.IsAbs(cfg.Socket) || filepath.Clean(cfg.Socket) != cfg.Socket ||
		cfg.Socket == "/" || !visibleASCII(cfg.Socket, 107) || !dnsSubdomain(cfg.NodeName) ||
		cfg.Timeout <= 0 || cfg.Timeout > maxTimeout || (cfg.Incarnation != "" && !validRuntimeIncarnation(cfg.Incarnation)) {
		return nil, ErrRuntimeConfig
	}
	connection, err := grpc.NewClient("passthrough:///iori-local-cri",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return cfg.dial(ctx)
		}),
		grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxCRIReply)))
	if err != nil {
		return nil, ErrRuntimeConfig
	}
	return &RuntimeReader{
		connection: connection, client: cri.NewRuntimeServiceClient(connection), images: cri.NewImageServiceClient(connection),
		nodeName: cfg.NodeName, timeout: cfg.Timeout,
	}, nil
}

func (r *RuntimeReader) Close() error { return r.connection.Close() }

// Observe verifies the exact ID of one ready regular container of a selected
// Pod. The caller must obtain the Pod from an independently trusted LIST.
func (r *RuntimeReader) Observe(ctx context.Context, pod Pod, name string) (RuntimeIdentity, error) {
	containerID, observedStart, valid := selectedRuntimeContainer(pod, r.nodeName, name)
	if !valid {
		return RuntimeIdentity{}, ErrRuntimeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	list, err := r.client.ListContainers(ctx, &cri.ListContainersRequest{Filter: &cri.ContainerFilter{Id: containerID}})
	if err != nil || len(list.GetContainers()) != 1 {
		return RuntimeIdentity{}, ErrRuntimeUnavailable
	}
	listed := list.GetContainers()[0]
	if listed.GetId() != containerID || listed.GetMetadata().GetName() != name ||
		listed.GetState() != cri.ContainerState_CONTAINER_RUNNING || !containerdID.MatchString(listed.GetPodSandboxId()) {
		return RuntimeIdentity{}, ErrRuntimeUnavailable
	}
	sandboxID := listed.GetPodSandboxId()
	sandboxes, err := r.client.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: sandboxID})
	sandbox := sandboxes.GetStatus()
	metadata := sandbox.GetMetadata()
	if err != nil || sandbox.GetId() != sandboxID || sandbox.GetState() != cri.PodSandboxState_SANDBOX_READY ||
		sandbox.GetCreatedAt() <= 0 || sandbox.GetCreatedAt() > listed.GetCreatedAt() ||
		metadata.GetUid() != string(pod.UID) || metadata.GetName() != pod.Name || metadata.GetNamespace() != pod.Namespace {
		return RuntimeIdentity{}, ErrRuntimeUnavailable
	}
	result, err := r.client.ContainerStatus(ctx, &cri.ContainerStatusRequest{ContainerId: containerID})
	status := result.GetStatus()
	namespaces := sandbox.GetLinux().GetNamespaces().GetOptions()
	requestedImage := listed.GetImage().GetUserSpecifiedImage()
	if err != nil || ctx.Err() != nil || !matchesRuntimeStatus(listed, status, name) ||
		(requestedImage != "" && !visibleASCII(requestedImage, 1024)) ||
		time.Unix(0, status.GetStartedAt()).Unix() != observedStart.Unix() {
		return RuntimeIdentity{}, ErrRuntimeUnavailable
	}
	return RuntimeIdentity{
		PodUID: pod.UID, ResourceVersion: pod.ResourceVersion, NodeName: pod.NodeName, ContainerName: name,
		ContainerID: containerID, SandboxID: sandboxID, Attempt: status.GetMetadata().GetAttempt(),
		StartedAt: time.Unix(0, status.GetStartedAt()).UTC(), ListedImageRef: listed.GetImageRef(),
		RequestedImage: requestedImage, ImageRef: status.GetImageRef(), ImageID: status.GetImageId(),
		podNetwork: namespaces != nil && namespaces.GetNetwork() == cri.NamespaceMode_POD,
	}, nil
}

func selectedRuntimeContainer(pod Pod, node, name string) (string, time.Time, bool) {
	if pod.NodeName != node || pod.Ready != ReadyTrue || pod.Phase != PodRunning || pod.DeletionTimestamp != nil ||
		!dnsSubdomain(pod.Name) || !nameform.OK(pod.Namespace) || !nameform.OK(name) ||
		!visibleASCII(string(pod.UID), 512) || !validVersion(pod.ResourceVersion) {
		return "", time.Time{}, false
	}
	var id string
	var started time.Time
	for _, status := range pod.ContainerStatuses {
		if status.Name != name {
			continue
		}
		value, matches := strings.CutPrefix(status.ContainerID, containerdPrefix)
		if id != "" || !status.Ready || status.State != ContainerRunning || !matches || !containerdID.MatchString(value) ||
			status.RunningSince == nil || status.RunningSince.IsZero() {
			return "", time.Time{}, false
		}
		id = value
		started = *status.RunningSince
	}
	return id, started, id != ""
}

func matchesRuntimeStatus(listed *cri.Container, status *cri.ContainerStatus, name string) bool {
	// Containerd can return an internal reference in ListContainers and a
	// repository digest in ContainerStatus. ImageId can be absent in both.
	listedImageID, statusImageID := listed.GetImageId(), status.GetImageId()
	return status.GetId() == listed.GetId() && status.GetMetadata().GetName() == name &&
		status.GetMetadata().GetAttempt() == listed.GetMetadata().GetAttempt() &&
		status.GetState() == cri.ContainerState_CONTAINER_RUNNING && status.GetFinishedAt() == 0 &&
		status.GetCreatedAt() > 0 && status.GetCreatedAt() == listed.GetCreatedAt() && status.GetStartedAt() >= status.GetCreatedAt() &&
		visibleASCII(listed.GetImageRef(), 1024) && visibleASCII(status.GetImageRef(), 1024) &&
		(listedImageID == "" || visibleASCII(listedImageID, 1024)) && (statusImageID == "" || visibleASCII(statusImageID, 1024)) &&
		(listedImageID == "" || statusImageID == "" || listedImageID == statusImageID)
}

func dialRuntime(ctx context.Context, socket string, expectedUID uint32) (net.Conn, error) {
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, ErrRuntimeUnavailable
	}
	unixConn, ok := connection.(*net.UnixConn)
	if ok && runtimePeerMatches(unixConn, expectedUID) {
		return connection, nil
	}
	_ = connection.Close()
	return nil, ErrRuntimeUnavailable
}

func runtimePeerMatches(connection *net.UnixConn, expectedUID uint32) bool {
	socket, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var peerErr error
	err = socket.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peerErr == nil && peer != nil && peer.Uid == expectedUID
}

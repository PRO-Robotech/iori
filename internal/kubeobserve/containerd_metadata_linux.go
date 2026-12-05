// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"time"
	"unicode/utf8"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	content "github.com/containerd/containerd/api/services/content/v1"
	images "github.com/containerd/containerd/api/services/images/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	containerdNamespaceHeader      = "containerd-namespace"
	containerdKubernetesNamespace  = "k8s.io"
	containerdOCIManifest          = "application/vnd.oci.image.manifest.v1+json"
	containerdDockerManifest       = "application/vnd.docker.distribution.manifest.v2+json"
	maxContainerdBlobBytes         = 4 << 20
	maxContainerdBlobChunks        = 64
	maxContainerdContentReplyBytes = (1 << 20) + 64 // A 1 MiB containerd chunk plus its protobuf wrapper.
)

// ContainerdMetadataObservation is the current record of one container and
// its exact image metadata on a trusted node. Containerd can update these
// records. A distinct source must establish their binding at container CREATE.
type ContainerdMetadataObservation struct {
	ContainerID, SandboxID                 string
	ImageReference, ManifestDigest         string
	ConfigDigest, ManifestMediaType        string
	ConfigMediaType                        string
	ManifestSize                           int64
	ContainerCreatedAt, ContainerUpdatedAt time.Time
	ImageCreatedAt, ImageUpdatedAt         time.Time
}

// ContainerdMetadataReader reads the native containerd API on the installed
// node. The Unix socket and its gRPC connection are private to that service.
type ContainerdMetadataReader struct {
	connection   *grpc.ClientConn
	nodeName     string
	timeout      time.Duration
	getContainer func(context.Context, *containers.GetContainerRequest, ...grpc.CallOption) (*containers.GetContainerResponse, error)
	getImage     func(context.Context, *images.GetImageRequest, ...grpc.CallOption) (*images.GetImageResponse, error)
	readContent  func(context.Context, *content.ReadContentRequest, ...grpc.CallOption) (content.Content_ReadClient, error)
}

func NewContainerdMetadataReader(cfg RuntimeConfig) (*ContainerdMetadataReader, error) {
	if !filepath.IsAbs(cfg.Socket) || filepath.Clean(cfg.Socket) != cfg.Socket ||
		cfg.Socket == "/" || !visibleASCII(cfg.Socket, 107) || !dnsSubdomain(cfg.NodeName) ||
		cfg.Timeout <= 0 || cfg.Timeout > maxTimeout || (cfg.Incarnation != "" && !validRuntimeIncarnation(cfg.Incarnation)) {
		return nil, ErrRuntimeConfig
	}
	connection, err := grpc.NewClient("passthrough:///iori-local-containerd",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return cfg.dial(ctx)
		}),
		grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxCRIReply)))
	if err != nil {
		return nil, ErrRuntimeConfig
	}
	return &ContainerdMetadataReader{
		connection: connection, nodeName: cfg.NodeName, timeout: cfg.Timeout,
		getContainer: containers.NewContainersClient(connection).Get,
		getImage:     images.NewImagesClient(connection).Get,
		readContent:  content.NewContentClient(connection).Read,
	}, nil
}

func (r *ContainerdMetadataReader) Close() error { return r.connection.Close() }

// Observe compares containerd's stored image name and local manifest to the
// exact reference selected by the approved plan. Current container and image
// records bracket digest verification of both blobs under one deadline.
func (r *ContainerdMetadataReader) Observe(ctx context.Context, runtime RuntimeIdentity,
	expected ExpectedImageConfig,
) (ContainerdMetadataObservation, error) {
	ref := expected.reference()
	if r == nil || r.connection == nil || ref == "" {
		return ContainerdMetadataObservation{}, ErrRuntimeConfig
	}
	if runtime.NodeName != r.nodeName || !containerdID.MatchString(runtime.ContainerID) ||
		!containerdID.MatchString(runtime.SandboxID) || runtime.ContainerID == runtime.SandboxID ||
		runtime.RequestedImage != ref || runtime.ListedImageRef != expected.ConfigDigest || runtime.StartedAt.Unix() <= 0 {
		return ContainerdMetadataObservation{}, ErrRuntimeUnavailable
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(containerdNamespaceHeader, containerdKubernetesNamespace))
	container, err := r.readContainerRecord(ctx, runtime, ref)
	if err != nil {
		return ContainerdMetadataObservation{}, err
	}
	image, err := r.readImageRecord(ctx, ref, expected.ManifestDigest)
	if err != nil {
		return ContainerdMetadataObservation{}, err
	}
	manifest, err := r.readBlob(ctx, image.descriptor)
	if err != nil {
		return ContainerdMetadataObservation{}, err
	}
	config, err := containerdManifestConfig(manifest, image.descriptor.mediaType, expected.ConfigDigest)
	if err != nil {
		return ContainerdMetadataObservation{}, err
	}
	if _, err := r.readBlob(ctx, config); err != nil {
		return ContainerdMetadataObservation{}, err
	}
	lastImage, err := r.readImageRecord(ctx, ref, expected.ManifestDigest)
	if err != nil || lastImage != image {
		return ContainerdMetadataObservation{}, ErrRuntimeUnavailable
	}
	lastContainer, err := r.readContainerRecord(ctx, runtime, ref)
	if err != nil || lastContainer != container || ctx.Err() != nil {
		return ContainerdMetadataObservation{}, ErrRuntimeUnavailable
	}
	return ContainerdMetadataObservation{
		ContainerID: runtime.ContainerID, SandboxID: runtime.SandboxID, ImageReference: ref,
		ManifestDigest: image.descriptor.digest, ConfigDigest: config.digest, ManifestMediaType: image.descriptor.mediaType,
		ConfigMediaType: config.mediaType, ManifestSize: image.descriptor.size,
		ContainerCreatedAt: container.createdAt, ContainerUpdatedAt: container.updatedAt,
		ImageCreatedAt: image.times.createdAt, ImageUpdatedAt: image.times.updatedAt,
	}, nil
}

type containerdRecordTimes struct {
	createdAt time.Time
	updatedAt time.Time
}

func containerdTimes(created, updated *timestamppb.Timestamp) (containerdRecordTimes, bool) {
	if created.CheckValid() != nil || updated.CheckValid() != nil {
		return containerdRecordTimes{}, false
	}
	times := containerdRecordTimes{createdAt: created.AsTime(), updatedAt: updated.AsTime()}
	return times, times.createdAt.Unix() > 0 && !times.updatedAt.Before(times.createdAt)
}

func (r *ContainerdMetadataReader) readContainerRecord(ctx context.Context, runtime RuntimeIdentity,
	ref string,
) (containerdRecordTimes, error) {
	reply, err := r.getContainer(ctx, &containers.GetContainerRequest{ID: runtime.ContainerID})
	record := reply.GetContainer()
	if err != nil || record.GetID() != runtime.ContainerID || record.GetSandbox() != runtime.SandboxID || record.GetImage() != ref {
		return containerdRecordTimes{}, ErrRuntimeUnavailable
	}
	times, valid := containerdTimes(record.GetCreatedAt(), record.GetUpdatedAt())
	if !valid || times.createdAt.After(runtime.StartedAt) {
		return containerdRecordTimes{}, ErrRuntimeUnavailable
	}
	return times, nil
}

type containerdBlobDescriptor struct {
	digest, mediaType string
	size              int64
}

func (d containerdBlobDescriptor) valid() bool {
	return imageDigest.MatchString(d.digest) && d.size > 0 && d.size <= maxContainerdBlobBytes
}

type containerdImageRecord struct {
	descriptor containerdBlobDescriptor
	times      containerdRecordTimes
}

func (r *ContainerdMetadataReader) readImageRecord(ctx context.Context, ref, expectedDigest string) (containerdImageRecord, error) {
	reply, err := r.getImage(ctx, &images.GetImageRequest{Name: ref})
	image := reply.GetImage()
	if err != nil || image.GetName() != ref {
		return containerdImageRecord{}, ErrRuntimeUnavailable
	}
	target := image.GetTarget()
	descriptor := containerdBlobDescriptor{digest: target.GetDigest(), mediaType: target.GetMediaType(), size: target.GetSize()}
	times, valid := containerdTimes(image.GetCreatedAt(), image.GetUpdatedAt())
	if !valid || !descriptor.valid() || descriptor.digest != expectedDigest || containerdConfigMediaType(descriptor.mediaType) == "" {
		return containerdImageRecord{}, ErrRuntimeUnavailable
	}
	return containerdImageRecord{descriptor: descriptor, times: times}, nil
}

func (r *ContainerdMetadataReader) readBlob(ctx context.Context, descriptor containerdBlobDescriptor) ([]byte, error) {
	// Containerd clips the request to the actual size. Asking for one more
	// byte detects an oversized object without streaming beyond that bound.
	stream, err := r.readContent(ctx, &content.ReadContentRequest{Digest: descriptor.digest, Size: descriptor.size + 1},
		grpc.MaxCallRecvMsgSize(maxContainerdContentReplyBytes))
	if err != nil {
		return nil, ErrRuntimeUnavailable
	}
	raw := make([]byte, 0, descriptor.size)
	for range maxContainerdBlobChunks {
		chunk, err := stream.Recv()
		offset := int64(len(raw))
		if err == io.EOF && ctx.Err() == nil && offset == descriptor.size && containerdDigest(raw) == descriptor.digest {
			return raw, nil
		}
		part := chunk.GetData()
		if err != nil || len(part) == 0 || chunk.GetOffset() != offset || int64(len(part)) > descriptor.size-offset {
			return nil, ErrRuntimeUnavailable
		}
		raw = append(raw, part...)
	}
	return nil, ErrRuntimeUnavailable
}

func containerdDigest(raw []byte) string {
	hash := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(hash[:])
}

func containerdManifestConfig(raw []byte, manifestMediaType, expectedDigest string) (containerdBlobDescriptor, error) {
	var version int
	var mediaType *string
	var descriptor json.RawMessage
	var layers []json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"schemaVersion": &version, "mediaType": &mediaType, "config": &descriptor, "layers": &layers,
	}) != nil || version != 2 || layers == nil || (mediaType != nil && *mediaType != manifestMediaType) {
		return containerdBlobDescriptor{}, ErrRuntimeUnavailable
	}
	var config containerdBlobDescriptor
	if readObject(descriptor, map[string]any{"digest": &config.digest, "mediaType": &config.mediaType, "size": &config.size}) != nil ||
		!config.valid() || config.digest != expectedDigest || config.mediaType != containerdConfigMediaType(manifestMediaType) {
		return containerdBlobDescriptor{}, ErrRuntimeUnavailable
	}
	return config, nil
}

func containerdConfigMediaType(manifestMediaType string) string {
	switch manifestMediaType {
	case containerdOCIManifest:
		return "application/vnd.oci.image.config.v1+json"
	case containerdDockerManifest:
		return "application/vnd.docker.container.image.v1+json"
	default:
		return ""
	}
}

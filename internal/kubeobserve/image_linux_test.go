// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func imageConfigFixture() (*runtimeFixture, Pod, ExpectedImageConfig) {
	fixture, pod := newRuntimeFixture()
	expected := ExpectedImageConfig{
		Repository:     "zot.example.test/tenant/web",
		ManifestDigest: "sha256:" + strings.Repeat("1", 64),
		ConfigDigest:   "sha256:" + strings.Repeat("2", 64),
	}
	fixture.imageReference = expected.Repository + "@" + expected.ManifestDigest
	otherReference := expected.Repository + "@sha256:" + strings.Repeat("3", 64)
	listed := fixture.list.Containers[0]
	listed.ImageRef, listed.ImageId = expected.ConfigDigest, ""
	listed.Image = &cri.ImageSpec{Image: expected.ConfigDigest, UserSpecifiedImage: fixture.imageReference}
	// ContainerStatus may report another alias that references the same OCI config.
	fixture.status.Status.ImageRef, fixture.status.Status.ImageId = otherReference, ""
	fixture.image = &cri.ImageStatusResponse{Image: &cri.Image{
		Id: expected.ConfigDigest, RepoDigests: []string{otherReference, fixture.imageReference},
	}}
	return fixture, pod, expected
}

func TestObserveImageConfigJoinsPinnedRequestAndRecordedConfig(t *testing.T) {
	fixture, pod, expected := imageConfigFixture()
	reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	result, err := reader.ObserveImageConfig(t.Context(), pod, testCRIName, expected)
	if err != nil || result.Container.PodUID != pod.UID || result.Container.ContainerID != testContainerID ||
		result.Container.RequestedImage != fixture.imageReference || result.ImageStoreReference != fixture.imageReference ||
		result.ConfigDigest != expected.ConfigDigest || fixture.calls.Load() != 7 {
		t.Fatalf("unexpected image observation: %+v, calls %d, error %v", result, fixture.calls.Load(), err)
	}
}

func TestObserveImageConfigRejectsUnconfirmedAssociation(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*runtimeFixture, *ExpectedImageConfig)
		calls  int32
		want   error
	}{
		{"tagged_repository", func(_ *runtimeFixture, e *ExpectedImageConfig) { e.Repository += ":latest" }, 0, ErrRuntimeConfig},
		{"bad_config_digest", func(_ *runtimeFixture, e *ExpectedImageConfig) { e.ConfigDigest = "sha256:123" }, 0, ErrRuntimeConfig},
		{"same_config_other_pinned_request", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.list.Containers[0].Image.UserSpecifiedImage = f.status.Status.ImageRef
		}, 3, ErrRuntimeUnavailable},
		{"missing_pinned_request", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.list.Containers[0].Image.UserSpecifiedImage = ""
		}, 3, ErrRuntimeUnavailable},
		{"manifest_alias_as_stored_ID", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.list.Containers[0].ImageRef = f.imageReference
		}, 3, ErrRuntimeUnavailable},
		{"conflicting_optional_config_ID", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.status.Status.ImageId = "sha256:" + strings.Repeat("7", 64)
		}, 3, ErrRuntimeUnavailable},
		{"reference_absent_from_image_store", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.image.Image.RepoDigests = f.image.Image.RepoDigests[:1]
		}, 4, ErrRuntimeUnavailable},
		{"different_local_config", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.image.Image.Id = "sha256:" + strings.Repeat("4", 64)
		}, 4, ErrRuntimeUnavailable},
		{"removed_local_image", func(f *runtimeFixture, _ *ExpectedImageConfig) { f.image.Image = nil }, 4, ErrRuntimeUnavailable},
		{"container_exited_during_lookup", func(f *runtimeFixture, _ *ExpectedImageConfig) {
			f.lastStatus = proto.CloneOf(f.status)
			f.lastStatus.Status.State = cri.ContainerState_CONTAINER_EXITED
		}, 7, ErrRuntimeUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, pod, expected := imageConfigFixture()
			test.change(fixture, &expected)
			reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			result, err := reader.ObserveImageConfig(t.Context(), pod, testCRIName, expected)
			if !errors.Is(err, test.want) || result != (ImageConfigObservation{}) || fixture.calls.Load() != test.calls {
				t.Fatalf("observation %+v, calls %d, error %v", result, fixture.calls.Load(), err)
			}
		})
	}
}

// Record the client's exact deadline before gRPC translates it to a relative
// timeout on the wire. The fixture still handles a real stalled RPC.
type budgetImageClient struct {
	cri.ImageServiceClient
	deadline time.Time
	code     codes.Code
}

func (c *budgetImageClient) ImageStatus(ctx context.Context, req *cri.ImageStatusRequest, opts ...grpc.CallOption) (*cri.ImageStatusResponse, error) {
	c.deadline, _ = ctx.Deadline()
	reply, err := c.ImageServiceClient.ImageStatus(ctx, req, opts...)
	c.code = status.Code(err)
	return reply, err
}

func TestObserveImageConfigHonorsCallerBudget(t *testing.T) {
	fixture, pod, expected := imageConfigFixture()
	fixture.stalledImage = true
	reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	images := &budgetImageClient{ImageServiceClient: reader.images}
	reader.images = images
	result, err := reader.ObserveImageConfig(ctx, pod, testCRIName, expected)
	if !errors.Is(err, ErrRuntimeUnavailable) || !images.deadline.Equal(deadline) || images.code != codes.DeadlineExceeded ||
		result != (ImageConfigObservation{}) || fixture.calls.Load() != 4 {
		t.Fatalf("observation %+v, calls %d, error %v, RPC %v, deadline %v, want %v", result, fixture.calls.Load(), err, images.code, images.deadline, deadline)
	}
	// The RPC deadline can fire before the caller's timer is scheduled.
	// Check both deadlines without assuming a scheduler order.
	<-ctx.Done()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("caller ended with %v", ctx.Err())
	}
}

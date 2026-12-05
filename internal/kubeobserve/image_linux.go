// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"regexp"
	"slices"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/spec"
)

var imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// ExpectedImageConfig is the platform descriptor already verified by the
// installation's registry authority. Repository is a normalized, untagged OCI
// repository. ManifestDigest identifies a platform manifest in that repository.
type ExpectedImageConfig struct {
	Repository     string
	ManifestDigest string
	ConfigDigest   string
}

// ImageConfigObservation is a point observation on the installed containerd
// version. ConfigDigest comes from the container's stored image ID.
// ImageStoreReference records the image store's association with that config.
// Multiple platform manifests may share the same config, so this association
// is insufficient to identify the manifest selected when the container started.
type ImageConfigObservation struct {
	Container           RuntimeIdentity
	ConfigDigest        string
	ImageStoreReference string
}

// ObserveImageConfig compares the pinned kubelet request and the running
// container's stored image identity with the expected descriptor. It checks the
// same reference in the local image store and repeats the container observation
// within the original time budget. The result carries no readiness interval.
func (r *RuntimeReader) ObserveImageConfig(ctx context.Context, pod Pod, name string,
	expected ExpectedImageConfig,
) (ImageConfigObservation, error) {
	ref := expected.reference()
	if r == nil || r.images == nil || ref == "" {
		return ImageConfigObservation{}, ErrRuntimeConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	first, err := r.Observe(ctx, pod, name)
	// On the supported containerd profile, ListContainers exposes the image
	// ID recorded at container creation. ContainerStatus.ImageRef can instead
	// be a repository digest selected later from all current aliases.
	if err != nil || first.RequestedImage != ref || first.ListedImageRef != expected.ConfigDigest ||
		(first.ImageID != "" && first.ImageID != expected.ConfigDigest) {
		return ImageConfigObservation{}, ErrRuntimeUnavailable
	}
	reply, err := r.images.ImageStatus(ctx, &cri.ImageStatusRequest{Image: &cri.ImageSpec{Image: ref}})
	image := reply.GetImage()
	if err != nil || ctx.Err() != nil || image.GetId() != expected.ConfigDigest || !slices.Contains(image.GetRepoDigests(), ref) {
		return ImageConfigObservation{}, ErrRuntimeUnavailable
	}
	last, err := r.Observe(ctx, pod, name)
	if err != nil || first != last {
		return ImageConfigObservation{}, ErrRuntimeUnavailable
	}
	return ImageConfigObservation{Container: last, ConfigDigest: image.GetId(), ImageStoreReference: ref}, nil
}

func (e ExpectedImageConfig) reference() string {
	if !imageDigest.MatchString(e.ConfigDigest) || e.ConfigDigest == e.ManifestDigest {
		return ""
	}
	ref := e.Repository + "@" + e.ManifestDigest
	if _, err := spec.ParseImage(ref); err != nil {
		return ""
	}
	return ref
}

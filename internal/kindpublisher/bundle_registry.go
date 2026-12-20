// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	bundleContentAnnotation   = "dev.sigstore.bundle.content"
	bundlePredicateAnnotation = "dev.sigstore.bundle.predicateType"
	maxBundleReferrers        = 128
)

var errPublisherBundleMissing = errors.New("Zot has no valid publisher bundle for the exact image")

type bundleReferrer []byte

func (raw bundleReferrer) RawManifest() ([]byte, error) { return raw, nil }

func (bundleReferrer) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

func (r publisherRegistry) pushBundle(ctx context.Context, expected subject, image v1.Descriptor, bundle []byte) (string, error) {
	ref, err := r.reference(expected.image)
	if err != nil || image.Digest.String() != expected.digest || ref.Identifier() != expected.digest {
		return "", errors.New("signature requires the verified Zot manifest")
	}
	bundleDigest := "sha256:" + hashBytes(bundle)
	bundleHash, _ := v1.NewHash(bundleDigest)
	config := []byte("{}")
	configHash, _ := v1.NewHash("sha256:" + hashBytes(config))
	manifest, err := json.Marshal(v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  bundleMedia,
		Config: v1.Descriptor{
			MediaType: types.OCIEmptyJSON, Digest: configHash, Size: int64(len(config)), ArtifactType: bundleMedia,
		},
		Subject: &v1.Descriptor{MediaType: image.MediaType, Digest: image.Digest, Size: image.Size},
		Layers: []v1.Descriptor{{
			MediaType: types.MediaType(bundleMedia), Digest: bundleHash, Size: int64(len(bundle)),
			Annotations: map[string]string{"org.opencontainers.image.title": strings.Replace(bundleDigest, ":", "-", 1) + ".sigstore.json"},
		}},
		Annotations: map[string]string{
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
			bundleContentAnnotation:            "dsse-envelope", bundlePredicateAnnotation: signatureType,
		},
	})
	if err != nil {
		return "", err
	}

	digest := "sha256:" + hashBytes(manifest)
	attachment := ref.Context().Digest(digest)
	options := append(r.options(ctx, attachment, true, expected.digest), remote.WithReferrersTagFallback(false))
	pusher, err := remote.NewPusher(options...)
	if err != nil ||
		pusher.Upload(ctx, ref.Context(), static.NewLayer(config, types.OCIEmptyJSON)) != nil ||
		pusher.Upload(ctx, ref.Context(), static.NewLayer(bundle, types.MediaType(bundleMedia))) != nil ||
		pusher.Put(ctx, attachment, bundleReferrer(manifest)) != nil {
		return "", errors.New("could not publish the Sigstore referrer to Zot")
	}
	return digest, nil
}

func (r publisherRegistry) readVerifiedBundle(ctx context.Context, expected subject, image v1.Descriptor, issued string, key publisherKey) ([]byte, error) {
	ref, err := r.reference(expected.image)
	if err != nil || ref.Identifier() != expected.digest {
		return nil, errors.New("invalid immutable image reference for Sigstore readback")
	}
	subjectRef := ref.Context().Digest(expected.digest)
	candidates, err := r.bundleReferrers(ctx, subjectRef)
	if err != nil {
		return nil, err
	}
	for _, candidate := range candidates {
		if (issued != "" && candidate.Digest.String() != issued) ||
			candidate.Annotations[bundleContentAnnotation] != "dsse-envelope" ||
			candidate.Annotations[bundlePredicateAnnotation] != signatureType {
			continue
		}
		raw, err := r.readRegistryBundle(ctx, subjectRef, image, candidate)
		if err == nil && key.verifyBundle(ctx, raw, expected) == nil {
			return raw, nil
		}
	}
	return nil, errPublisherBundleMissing
}

func (r publisherRegistry) bundleReferrers(ctx context.Context, subjectRef name.Digest) ([]v1.Descriptor, error) {
	options := append(r.options(ctx, subjectRef, false, subjectRef.DigestStr()), remote.WithReferrersTagFallback(false))
	index, err := remote.Referrers(subjectRef, options...)
	if err != nil {
		return nil, errors.New("could not discover the image signature in Zot")
	}
	discovery, err := index.IndexManifest()
	if err != nil || discovery.SchemaVersion != 2 || discovery.MediaType != types.OCIImageIndex || len(discovery.Manifests) > maxBundleReferrers {
		return nil, errors.New("invalid Sigstore referrer index")
	}
	return discovery.Manifests, nil
}

func (r publisherRegistry) readRegistryBundle(ctx context.Context, subjectRef name.Digest, image, candidate v1.Descriptor) ([]byte, error) {
	invalid := errors.New("invalid Zot signature attachment")
	if candidate.MediaType != types.OCIManifestSchema1 || candidate.Size <= 0 || candidate.Size > maxManifest {
		return nil, invalid
	}
	attachment := subjectRef.Context().Digest(candidate.Digest.String())
	descriptor, err := r.readManifest(ctx, attachment.Name(), candidate.Digest.String())
	if err != nil || descriptor.Size != candidate.Size {
		return nil, invalid
	}
	manifest, err := v1.ParseManifest(bytes.NewReader(descriptor.Manifest))
	if err != nil || manifest.SchemaVersion != 2 || manifest.MediaType != types.OCIManifestSchema1 ||
		manifest.ArtifactType != bundleMedia || !matchesBundleSubject(manifest.Subject, image) ||
		manifest.Annotations[bundleContentAnnotation] != "dsse-envelope" ||
		manifest.Annotations[bundlePredicateAnnotation] != signatureType || len(manifest.Layers) != 1 {
		return nil, invalid
	}
	layer := manifest.Layers[0]
	digest := layer.Digest.String()
	if layer.MediaType != types.MediaType(bundleMedia) || !carrierSHA256.MatchString(digest) || layer.Size <= 0 || layer.Size > maxBundle || len(layer.URLs) != 0 {
		return nil, invalid
	}
	blob := subjectRef.Context().Digest(digest)
	content, err := remote.Layer(blob, r.options(ctx, blob, false, "")...)
	if err != nil {
		return nil, invalid
	}
	stream, err := content.Compressed()
	if err != nil {
		return nil, invalid
	}
	defer stream.Close()
	raw, err := io.ReadAll(io.LimitReader(stream, maxBundle+1))
	if err != nil || int64(len(raw)) != layer.Size || "sha256:"+hashBytes(raw) != digest {
		return nil, invalid
	}
	return raw, nil
}

func matchesBundleSubject(subject *v1.Descriptor, image v1.Descriptor) bool {
	return subject != nil && subject.Digest == image.Digest && subject.MediaType == image.MediaType && subject.Size == image.Size
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
	"golang.org/x/sys/unix"
)

const (
	carrierIndexType    = "application/vnd.oci.image.index.v1+json"
	carrierManifestType = "application/vnd.oci.image.manifest.v1+json"
	carrierConfigType   = "application/vnd.oci.image.config.v1+json"
	carrierLayerType    = "application/vnd.oci.image.layer.v1.tar"
	maxCarrierMetadata  = 16 << 10
	maxCarrierLayer     = 64 << 20
)

type carrierDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type carrierPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

func verifyCarrierInput(ctx context.Context, digest string) error {
	return validateCarrierLayout(ctx, carrierDir, digest, true)
}

func validateCarrierLayout(ctx context.Context, path, digest string, requireReadOnly bool) error {
	sha, ref, err := openOCIReleaseLayout(path, digest, carrierName, requireReadOnly)
	if err != nil {
		return err
	}
	defer sha.Close()
	return validateCarrierBlobs(ctx, sha, ref)
}

func openOCIReleaseLayout(path, digest, imageName string, requireReadOnly bool) (*os.File, carrierDescriptor, error) {
	dir, err := openCarrierDirectory(path)
	if err != nil {
		return nil, carrierDescriptor{}, errors.New("could not open the pinned OCI layout")
	}
	defer dir.Close()
	// Keep the verified release image on the read-only mount during publication.
	if requireReadOnly {
		var stat unix.Statfs_t
		if unix.Fstatfs(int(dir.Fd()), &stat) != nil || stat.Flags&unix.ST_RDONLY == 0 {
			return nil, carrierDescriptor{}, errors.New("the pinned OCI layout must be mounted read-only")
		}
	}
	if !carrierEntries(dir, "oci-layout", "index.json", "blobs") {
		return nil, carrierDescriptor{}, errors.New("unexpected files in the pinned OCI layout")
	}
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if _, ok := readCarrierMetadata(dir, "oci-layout", carrierDescriptor{}, &layout); !ok || layout.Version != "1.0.0" {
		return nil, carrierDescriptor{}, errors.New("invalid OCI layout version")
	}

	var index struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			carrierDescriptor
			Platform    carrierPlatform `json:"platform"`
			Annotations struct {
				Name string `json:"org.opencontainers.image.ref.name"`
			} `json:"annotations"`
		} `json:"manifests"`
	}
	if _, ok := readCarrierMetadata(dir, "index.json", carrierDescriptor{}, &index); !ok ||
		index.SchemaVersion != 2 || index.MediaType != carrierIndexType || len(index.Manifests) != 1 {
		return nil, carrierDescriptor{}, errors.New("the pinned OCI layout requires an index with exactly one manifest")
	}
	ref := index.Manifests[0]
	if ref.MediaType != carrierManifestType || !carrierSHA256.MatchString(ref.Digest) || ref.Digest != digest ||
		ref.Size <= 0 || ref.Size > maxCarrierMetadata || ref.Annotations.Name != imageName ||
		ref.Platform != (carrierPlatform{Architecture: "amd64", OS: "linux"}) {
		return nil, carrierDescriptor{}, errors.New("the OCI index does not select the pinned Linux/amd64 manifest")
	}

	blobs, err := openCarrierSubdirectory(dir, "blobs")
	if err != nil {
		return nil, carrierDescriptor{}, errors.New("could not open the OCI blob directory")
	}
	defer blobs.Close()
	if !carrierEntries(blobs, "sha256") {
		return nil, carrierDescriptor{}, errors.New("the OCI blob directory must contain only SHA-256 blobs")
	}
	sha, err := openCarrierSubdirectory(blobs, "sha256")
	if err != nil {
		return nil, carrierDescriptor{}, errors.New("could not open the OCI SHA-256 directory")
	}
	return sha, ref.carrierDescriptor, nil
}

type releaseImageManifest struct {
	SchemaVersion int                 `json:"schemaVersion"`
	MediaType     string              `json:"mediaType"`
	Config        carrierDescriptor   `json:"config"`
	Layers        []carrierDescriptor `json:"layers"`
	Annotations   map[string]string   `json:"annotations"`
}

func readReleaseImageManifest(dir *os.File, ref carrierDescriptor) ([]byte, releaseImageManifest, error) {
	var manifest releaseImageManifest
	raw, ok := readCarrierMetadata(dir, ref.filename(), ref, &manifest)
	if !ok ||
		manifest.SchemaVersion != 2 || manifest.MediaType != carrierManifestType || len(manifest.Layers) != 1 ||
		!manifest.Config.valid(carrierConfigType, maxCarrierMetadata) ||
		!manifest.Layers[0].valid(carrierLayerType, maxCarrierLayer) {
		return nil, releaseImageManifest{}, errors.New("invalid OCI manifest or blob descriptors")
	}
	cfg, layer := manifest.Config, manifest.Layers[0]
	if !carrierEntries(dir, ref.filename(), cfg.filename(), layer.filename()) {
		return nil, releaseImageManifest{}, errors.New("unexpected or missing blobs in the pinned OCI image")
	}
	return raw, manifest, nil
}

func validateCarrierBlobs(ctx context.Context, dir *os.File, ref carrierDescriptor) error {
	_, manifest, err := readReleaseImageManifest(dir, ref)
	if err != nil {
		return err
	}
	cfg, layer := manifest.Config, manifest.Layers[0]
	if err := verifyCarrierBlob(ctx, dir, cfg, maxCarrierMetadata); err != nil {
		return errors.Join(errors.New("invalid configuration blob for the pinned carrier"), err)
	}
	if err := verifyCarrierBlob(ctx, dir, layer, maxCarrierLayer); err != nil {
		return errors.Join(errors.New("invalid launcher layer for the pinned carrier"), err)
	}
	return nil
}

func (d carrierDescriptor) valid(mediaType string, limit int64) bool {
	return d.MediaType == mediaType && carrierSHA256.MatchString(d.Digest) && d.Size > 0 && d.Size <= limit
}

func (d carrierDescriptor) filename() string {
	return strings.TrimPrefix(d.Digest, "sha256:")
}

func openCarrierDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid carrier directory")
	}
	file, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		next, err := openCarrierSubdirectory(file, part)
		file.Close()
		if err != nil {
			return nil, err
		}
		file = next
	}
	return file, nil
}

func openCarrierSubdirectory(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

func carrierEntries(dir *os.File, expected ...string) bool {
	entries, err := dir.Readdirnames(len(expected) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	slices.Sort(entries)
	slices.Sort(expected)
	return slices.Equal(entries, expected)
}

func openCarrierFile(dir *os.File, name string, size, limit int64) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 ||
		stat.Size <= 0 || stat.Size > limit || (size != 0 && stat.Size != size) {
		file.Close()
		return nil, errors.New("invalid bounded carrier file")
	}
	return file, nil
}

func readCarrierMetadata(dir *os.File, name string, ref carrierDescriptor, value any) ([]byte, bool) {
	file, err := openCarrierFile(dir, name, ref.Size, maxCarrierMetadata)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxCarrierMetadata+1))
	if err != nil || len(raw) > maxCarrierMetadata || !utf8.Valid(raw) ||
		(ref.Size != 0 && (int64(len(raw)) != ref.Size || "sha256:"+hashBytes(raw) != ref.Digest)) {
		return nil, false
	}
	// Проверяем уникальность ключей перед типизированным разбором OCI JSON.
	if _, err := jcs.Transform(raw); err != nil {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return nil, false
	}
	return raw, true
}

func verifyCarrierBlob(ctx context.Context, dir *os.File, desc carrierDescriptor, limit int64) error {
	file, err := openCarrierFile(dir, desc.filename(), desc.Size, limit)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(carrierReader{ctx: ctx, Reader: file}, desc.Size+1))
	if err != nil {
		return err
	}
	if size != desc.Size || hex.EncodeToString(hash.Sum(nil)) != desc.filename() {
		return errors.New("carrier blob does not match its pinned size and SHA-256 digest")
	}
	return nil
}

type carrierReader struct {
	ctx context.Context
	io.Reader
}

func (r carrierReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(data)
}

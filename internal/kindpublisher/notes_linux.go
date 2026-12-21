// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const notesImageName = "iori-notes"

var errNotesLayout = errors.New("could not verify the bundled Notes OCI image")

func loadNotesImage(ctx context.Context, path, digest string, requireReadOnly bool) (v1.Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, ref, err := openOCIReleaseLayout(path, digest, notesImageName, requireReadOnly)
	if err != nil {
		return nil, errors.Join(errNotesLayout, err)
	}
	defer dir.Close()
	rawManifest, manifest, err := readReleaseImageManifest(dir, ref)
	if err != nil {
		return nil, errors.Join(errNotesLayout, err)
	}
	if manifest.Annotations["org.opencontainers.image.title"] != notesImageName {
		return nil, errors.Join(errNotesLayout, errors.New("unexpected Notes manifest title"))
	}
	desc := manifest.Layers[0]
	var cfg v1.ConfigFile
	rawConfig, ok := readCarrierMetadata(dir, manifest.Config.filename(), manifest.Config, &cfg)
	if !ok || cfg.OS != "linux" || cfg.Architecture != "amd64" || cfg.Variant != "" ||
		cfg.Config.Labels["org.opencontainers.image.title"] != notesImageName ||
		cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != 1 || cfg.RootFS.DiffIDs[0].String() != desc.Digest {
		return nil, errors.Join(errNotesLayout, errors.New("invalid Linux/amd64 Notes configuration"))
	}
	layer, err := readNotesLayer(ctx, dir, desc)
	if err != nil {
		return nil, errors.Join(errNotesLayout, err)
	}
	// Keep the authenticated bytes for Zot, including the original manifest
	// encoding. The upload never resolves the source paths again.
	return partial.CompressedToImage(notesImage{
		manifest: rawManifest, config: rawConfig,
		layer: notesLayer{data: layer, digest: cfg.RootFS.DiffIDs[0]},
	})
}

func readNotesLayer(ctx context.Context, dir *os.File, desc carrierDescriptor) ([]byte, error) {
	file, err := openCarrierFile(dir, desc.filename(), desc.Size, maxCarrierLayer)
	if err != nil {
		return nil, errors.New("could not open the bounded Notes layer")
	}
	defer file.Close()
	reader := carrierReader{ctx: ctx, Reader: file}
	raw := make([]byte, int(desc.Size))
	if _, err := io.ReadFull(reader, raw); err != nil {
		return nil, err
	}
	var extra [1]byte
	if _, err := reader.Read(extra[:]); err != io.EOF || hashBytes(raw) != desc.filename() {
		return nil, errors.New("Notes layer differs from its pinned size or SHA-256 digest")
	}
	archive := tar.NewReader(carrierReader{ctx: ctx, Reader: bytes.NewReader(raw)})
	if _, err := archive.Next(); err != nil {
		return nil, errors.New("Notes layer is not a non-empty TAR archive")
	}
	for {
		_, err := archive.Next()
		if err == io.EOF {
			return raw, nil
		}
		if err != nil {
			return nil, errors.New("invalid Notes TAR layer")
		}
	}
}

type notesImage struct {
	manifest, config []byte
	layer            notesLayer
}

func (i notesImage) RawManifest() ([]byte, error)        { return i.manifest, nil }
func (i notesImage) RawConfigFile() ([]byte, error)      { return i.config, nil }
func (i notesImage) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

func (i notesImage) LayerByDigest(digest v1.Hash) (partial.CompressedLayer, error) {
	if digest != i.layer.digest {
		return nil, errors.New("Notes image does not contain the requested layer")
	}
	return i.layer, nil
}

type notesLayer struct {
	data   []byte
	digest v1.Hash
}

func (l notesLayer) MediaType() (types.MediaType, error) { return types.OCIUncompressedLayer, nil }
func (l notesLayer) Digest() (v1.Hash, error)            { return l.digest, nil }
func (l notesLayer) DiffID() (v1.Hash, error)            { return l.digest, nil }
func (l notesLayer) Size() (int64, error)                { return int64(len(l.data)), nil }

func (l notesLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(l.data)), nil
}

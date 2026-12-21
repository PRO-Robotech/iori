// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestNotesImportUsesOnlyTheBundledSource(t *testing.T) {
	digest := "sha256:" + strings.Repeat("f", 64)
	cfg := ApplicationConfig{
		AccountID: fixtureAccount, ApplicationID: fixtureApplication, Registry: fixtureImporter,
		Source:            fixtureImporter + "/" + notesImportRepository + "@" + digest,
		ServiceAccountUID: "9f8d3500-c53d-41a1-ac83-8107c4dc6954",
	}
	want := destinationHost + "/iori/apps/" + fixtureAccount + "--" + fixtureApplication + "@" + digest
	if got, err := ApplicationImage(cfg); err != nil || got != want {
		t.Fatalf("unexpected Notes destination: %q, %v", got, err)
	}
	if err := RunApplication(t.Context(), cfg); !errors.Is(err, errNotesLayout) {
		t.Fatalf("missing pinned Notes digest must fail at the local source, got %v", err)
	}
	cfg.Registry = "other.test:5055"
	if err := RunApplication(t.Context(), cfg); err == nil || errors.Is(err, errNotesLayout) {
		t.Fatalf("a foreign authority reached the local Notes reader: %v", err)
	}
}

func TestNotesImageReadsTheShippedLayout(t *testing.T) {
	path := os.Getenv("IORI_TEST_NOTES_LAYOUT")
	if path == "" {
		t.Skip("set IORI_TEST_NOTES_LAYOUT to the packaged OCI layout")
	}
	digest := os.Getenv("IORI_TEST_NOTES_DIGEST")
	if !carrierSHA256.MatchString(digest) {
		t.Fatal("set IORI_TEST_NOTES_DIGEST to the independently pinned manifest SHA-256")
	}
	image, err := loadNotesImage(t.Context(), path, digest, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := image.RawManifest()
	if err != nil || "sha256:"+hashBytes(raw) != digest {
		t.Fatalf("the original manifest was not preserved: %v", err)
	}
	config, err := image.ConfigFile()
	if err != nil || config.OS != "linux" || config.Architecture != "amd64" || len(config.RootFS.DiffIDs) != 1 ||
		len(config.Config.Entrypoint) != 1 || config.Config.Entrypoint[0] != "/iori-notes" {
		t.Fatalf("shipped Notes config is incorrect: %v", err)
	}
	layers, err := image.Layers()
	if err != nil || len(layers) != 1 {
		t.Fatalf("expected a single Notes layer: %v", err)
	}
	layer := notesLayerBytes(t, layers[0])
	if "sha256:"+hashBytes(layer) != config.RootFS.DiffIDs[0].String() {
		t.Fatal("read-back layer differs from the image configuration")
	}
}

func TestNotesImageRejectsUnsafeOrMismatchedLayout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *notesFixture)
	}{
		{"wrong digest", func(t *testing.T, f *notesFixture) { f.digest = "sha256:" + strings.Repeat("a", 64) }},
		{"root symlink", func(t *testing.T, f *notesFixture) {
			link := filepath.Join(t.TempDir(), "notes")
			if err := os.Symlink(f.path, link); err != nil {
				t.Fatal(err)
			}
			f.path = link
		}},
		{"index symlink", func(t *testing.T, f *notesFixture) { moveAndLink(t, filepath.Join(f.path, "index.json")) }},
		{"blob directory symlink", func(t *testing.T, f *notesFixture) { moveAndLink(t, filepath.Join(f.path, "blobs")) }},
		{"layer symlink", func(t *testing.T, f *notesFixture) { moveAndLink(t, f.layer) }},
		{"layer hard link", func(t *testing.T, f *notesFixture) {
			if err := os.Link(f.layer, filepath.Join(t.TempDir(), "layer")); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong layer bytes", func(t *testing.T, f *notesFixture) {
			if err := changeCarrierTestFile(f.layer, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong layer size", func(t *testing.T, f *notesFixture) {
			if err := os.Truncate(f.layer, 1); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong config bytes", func(t *testing.T, f *notesFixture) {
			if err := changeCarrierTestFile(f.config, 0); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newNotesFixture(t, notesTestArchive(t), nil)
			tc.change(t, &fixture)
			if _, err := loadNotesImage(t.Context(), fixture.path, fixture.digest, false); !errors.Is(err, errNotesLayout) {
				t.Fatalf("invalid Notes layout accepted: %v", err)
			}
		})
	}
}

func TestNotesImageRequiresLinuxAMD64AndValidLayer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		editConfig func(*v1.ConfigFile)
		invalidTar bool
	}{
		{name: "arm64", editConfig: func(cfg *v1.ConfigFile) { cfg.Architecture = "arm64" }},
		{name: "wrong uncompressed digest", editConfig: func(cfg *v1.ConfigFile) {
			cfg.RootFS.DiffIDs[0] = v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("f", 64)}
		}},
		{name: "wrong image identity", editConfig: func(cfg *v1.ConfigFile) {
			cfg.Config.Labels["org.opencontainers.image.title"] = "other"
		}},
		{name: "bytes are not tar", invalidTar: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layer := notesTestArchive(t)
			if tc.invalidTar {
				layer = []byte("synthetic invalid archive")
			}
			f := newNotesFixture(t, layer, tc.editConfig)
			if _, err := loadNotesImage(t.Context(), f.path, f.digest, false); !errors.Is(err, errNotesLayout) {
				t.Fatalf("invalid Notes image accepted: %v", err)
			}
		})
	}
}

func TestNotesImageKeepsVerifiedBytesForUpload(t *testing.T) {
	archive := notesTestArchive(t)
	f := newNotesFixture(t, archive, nil)
	image, err := loadNotesImage(t.Context(), f.path, f.digest, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadNotesImage(t.Context(), f.path, f.digest, true); !errors.Is(err, errNotesLayout) {
		t.Fatalf("production verification accepted a writable layout: %v", err)
	}
	if err := changeCarrierTestFile(f.layer, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.config); err != nil {
		t.Fatal(err)
	}
	layers, err := image.Layers()
	if err != nil || len(layers) != 1 || !bytes.Equal(notesLayerBytes(t, layers[0]), archive) {
		t.Fatalf("upload reopened a source path after validation: %v", err)
	}
}

type notesFixture struct {
	path, digest, config, layer string
}

func newNotesFixture(t *testing.T, layer []byte, editConfig func(*v1.ConfigFile)) notesFixture {
	t.Helper()
	f := notesFixture{path: t.TempDir()}
	blobs := filepath.Join(f.path, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	store := func(media types.MediaType, raw []byte) (v1.Descriptor, string) {
		hex := hashBytes(raw)
		path := filepath.Join(blobs, hex)
		write(path, raw)
		return v1.Descriptor{MediaType: media, Size: int64(len(raw)), Digest: v1.Hash{Algorithm: "sha256", Hex: hex}}, path
	}
	layerDesc, layerPath := store(types.OCIUncompressedLayer, layer)
	f.layer = layerPath
	cfg := v1.ConfigFile{Architecture: "amd64", OS: "linux",
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{layerDesc.Digest}},
		Config: v1.Config{Labels: map[string]string{"org.opencontainers.image.title": notesImageName}},
	}
	if editConfig != nil {
		editConfig(&cfg)
	}
	cfgDesc, configPath := store(types.OCIConfigJSON, encode(cfg))
	f.config = configPath
	manifest := v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: cfgDesc,
		Layers: []v1.Descriptor{layerDesc}, Annotations: map[string]string{"org.opencontainers.image.title": notesImageName}}
	ref, _ := store(types.OCIManifestSchema1, encode(manifest))
	f.digest = ref.Digest.String()
	ref.Platform = &v1.Platform{OS: "linux", Architecture: "amd64"}
	ref.Annotations = map[string]string{"org.opencontainers.image.ref.name": notesImageName}
	write(filepath.Join(f.path, "index.json"), encode(v1.IndexManifest{
		SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{ref},
	}))
	write(filepath.Join(f.path, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	return f
}

func notesTestArchive(t *testing.T) []byte {
	t.Helper()
	const payload = "synthetic Notes layer"
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	if err := w.WriteHeader(&tar.Header{Name: "iori-notes", Mode: 0555, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return raw.Bytes()
}

func moveAndLink(t *testing.T, path string) {
	t.Helper()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func notesLayerBytes(t *testing.T, layer v1.Layer) []byte {
	t.Helper()
	rc, err := layer.Compressed()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

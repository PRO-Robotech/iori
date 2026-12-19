// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type carrierTestLayout struct {
	path, digest, config, layer string
}

func newCarrierTestLayout(t *testing.T, changes map[string]func(string) string) carrierTestLayout {
	t.Helper()
	path := t.TempDir()
	blobs := filepath.Join(path, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rewrite := func(name, raw string) []byte {
		t.Helper()
		if change := changes[name]; change != nil {
			return []byte(change(raw))
		}
		return []byte(raw)
	}
	blob := func(raw []byte) (string, string) {
		t.Helper()
		hash := hashBytes(raw)
		name := filepath.Join(blobs, hash)
		write(name, raw)
		return name, "sha256:" + hash
	}

	archive := []byte("fixture layer bytes")
	layer, layerDigest := blob(archive)
	labels := `{"org.opencontainers.image.title":"iori-launch-init","org.opencontainers.image.revision":"fff80aaea35554f0b0e596c91adf361e5a5dc7b1"}`
	platform := `"architecture":"amd64","os":"linux"`
	config := []byte(fmt.Sprintf(`{%s,"created":"2026-12-19T02:47:11Z","config":`+
		`{"Entrypoint":["/iori-launch","--install"],"User":"65532:65532","Labels":%s},`+
		`"rootfs":{"type":"layers","diff_ids":[%q]}}`, platform, labels, layerDigest))
	configFile, configDigest := blob(config)
	manifest := rewrite("manifest", fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},`+
		`"layers":[{"mediaType":%q,"digest":%q,"size":%d}],"annotations":%s}`, carrierManifestType,
		carrierConfigType, configDigest, len(config), carrierLayerType, layerDigest, len(archive), labels))
	_, manifestDigest := blob(manifest)
	write(filepath.Join(path, "oci-layout"), rewrite("layout", `{"imageLayoutVersion":"1.0.0"}`))
	write(filepath.Join(path, "index.json"), rewrite("index", fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{%s},"annotations":{"org.opencontainers.image.ref.name":"iori-launch-init"}}]}`,
		carrierIndexType, carrierManifestType, manifestDigest, len(manifest), platform)))
	return carrierTestLayout{path: path, digest: manifestDigest, config: configFile, layer: layer}
}

func TestCarrierLayoutValidatesTheFullReleaseImage(t *testing.T) {
	fixture := newCarrierTestLayout(t, nil)
	if err := validateCarrierLayout(t.Context(), fixture.path, fixture.digest, false); err != nil {
		t.Fatal(err)
	}
	if err := validateCarrierLayout(t.Context(), fixture.path, fixture.digest, true); err == nil ||
		!strings.Contains(err.Error(), "mounted read-only") {
		t.Fatalf("writable mount was not rejected: %v", err)
	}
	if err := validateCarrierLayout(t.Context(), fixture.path, "sha256:"+strings.Repeat("e", 64), false); err == nil ||
		!strings.Contains(err.Error(), "does not select") {
		t.Fatalf("unexpected manifest digest was not rejected: %v", err)
	}
}

func TestCarrierLayoutRejectsDifferentOCIProfiles(t *testing.T) {
	for _, tc := range []struct {
		name, file, old, new, want string
	}{
		{"layout version", "layout", "1.0.0", "1.1.0", "OCI layout version"},
		{"duplicate layout field", "layout", `"1.0.0"`, `"2.0.0","imageLayoutVersion":"1.0.0"`, "OCI layout version"},
		{"missing reference", "index", "iori-launch-init", "other", "does not select"},
		{"incorrect platform", "index", "amd64", "arm64", "does not select"},
		{"manifest list", "index", carrierManifestType, carrierIndexType, "does not select"},
		{"unknown blob fetch location", "manifest", `"config":{"mediaType":`, `"config":{"urls":["https://example.invalid/blob"],"mediaType":`, "blob descriptors"},
		{"compressed layer", "manifest", carrierLayerType, carrierLayerType + "+gzip", "blob descriptors"},
		{"nonlocal blob name", "manifest", `"layers":[{"mediaType":`, `"layers":[{"digest":"../../layer","mediaType":`, "blob descriptors"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCarrierTestLayout(t, map[string]func(string) string{
				tc.file: func(raw string) string {
					changed := strings.Replace(raw, tc.old, tc.new, 1)
					if raw == changed {
						t.Fatal("fixture mutation did not change the input")
					}
					return changed
				},
			})
			if err := validateCarrierLayout(t.Context(), fixture.path, fixture.digest, false); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q for the scoped fixture, got %v", tc.want, err)
			}
		})
	}
}

func TestCarrierLayoutRejectsUnsafeOrChangedFiles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*carrierTestLayout) error
	}{
		{"copied root symlink", func(f *carrierTestLayout) error {
			target := f.path
			f.path += "-link"
			t.Cleanup(func() { _ = os.Remove(f.path) })
			return os.Symlink(target, f.path)
		}},
		{"blobs directory link", func(f *carrierTestLayout) error {
			root := filepath.Join(f.path, "blobs")
			target := filepath.Join(t.TempDir(), "real-blobs")
			if err := os.Rename(root, target); err != nil {
				return err
			}
			return os.Symlink(target, root)
		}},
		{"linked configuration", func(f *carrierTestLayout) error {
			target := filepath.Join(t.TempDir(), "configuration")
			if err := os.Rename(f.config, target); err != nil {
				return err
			}
			return os.Symlink(target, f.config)
		}},
		{"hard-linked layer", func(f *carrierTestLayout) error {
			return os.Link(f.layer, filepath.Join(t.TempDir(), "layer"))
		}},
		{"named pipe replacing a blob", func(f *carrierTestLayout) error {
			if err := os.Remove(f.config); err != nil {
				return err
			}
			return unix.Mkfifo(f.config, 0600)
		}},
		{"unexpected blob", func(f *carrierTestLayout) error {
			return os.WriteFile(filepath.Join(filepath.Dir(f.config), "other"), []byte("unexpected"), 0600)
		}},
		{"oversized index", func(f *carrierTestLayout) error {
			return os.Truncate(filepath.Join(f.path, "index.json"), maxCarrierMetadata+1)
		}},
		{"oversized layer", func(f *carrierTestLayout) error {
			return os.Truncate(f.layer, maxCarrierLayer+1)
		}},
		{"changed manifest", func(f *carrierTestLayout) error {
			return changeCarrierTestFile(filepath.Join(filepath.Dir(f.config), strings.TrimPrefix(f.digest, "sha256:")), 0)
		}},
		{"changed configuration", func(f *carrierTestLayout) error {
			return changeCarrierTestFile(f.config, 0)
		}},
		{"changed launcher bytes", func(f *carrierTestLayout) error {
			return changeCarrierTestFile(f.layer, 0)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCarrierTestLayout(t, nil)
			if err := tc.change(&fixture); err != nil {
				t.Fatal(err)
			}
			if err := validateCarrierLayout(t.Context(), fixture.path, fixture.digest, false); err == nil {
				t.Fatal("unsafe or changed input was accepted")
			}
		})
	}
}

func changeCarrierTestFile(path string, offset int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.WriteAt([]byte{'X'}, offset)
	return err
}

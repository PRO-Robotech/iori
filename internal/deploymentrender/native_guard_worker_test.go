// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	nativeGuardOCIStateFile   = "IORI_NATIVE_D6_OCI_STATE_FILE"
	nativeGuardOCIRendererDir = "IORI_NATIVE_D6_OCI_RENDERER_DIR"
	nativeGuardOwnerPinFile   = "IORI_NATIVE_D6_OWNER_PIN_FILE"
	nativeGuardOwnerCAFile    = "IORI_NATIVE_D6_OWNER_CA_FILE"
)

type nativeGuardWorkerOCIImage struct {
	Reference      string `json:"reference"`
	Repository     string `json:"repository"`
	ManifestDigest string `json:"manifestDigest"`
	ConfigDigest   string `json:"configDigest"`
	ConfigBase64   string `json:"configBase64"`
}

type nativeGuardWorkerOCI struct {
	Origin   string                    `json:"origin"`
	Carrier  nativeGuardWorkerOCIImage `json:"carrier"`
	Payload  nativeGuardWorkerOCIImage `json:"payload"`
	Workload struct {
		Kind    string   `json:"kind"`
		Command []string `json:"command"`
		Args    []string `json:"args"`
	} `json:"workload"`
}

type nativeGuardWorkerProjection struct {
	Origin        string `json:"origin"`
	ProfileDigest string `json:"profileDigest"`
	ACLDigest     string `json:"aclDigest"`
}

type nativeGuardWorkerInputs struct {
	oci         nativeGuardWorkerOCI
	imageConfig []byte
	backend     *registry.OCIBackend
	ownerOrigin string
	ownerCA     []byte
	projection  nativeGuardWorkerProjection
}

func openNativeGuardWorkerInputs(t *testing.T, statePath string) *nativeGuardWorkerInputs {
	t.Helper()
	var result nativeGuardWorkerInputs
	raw := readNativeGuardWorkerFile(t, statePath, "installed OCI state", 1<<20)
	if json.Unmarshal(raw, &result.oci) != nil || result.oci.Workload.Kind != "worker" ||
		len(result.oci.Workload.Command) == 0 || result.oci.Workload.Args == nil ||
		!validNativeGuardWorkerHTTPS(result.oci.Origin, "127.0.0.1") {
		t.Fatal("invalid installed native Guard worker OCI state")
	}
	imageConfig, err := base64.StdEncoding.Strict().DecodeString(result.oci.Payload.ConfigBase64)
	if err != nil || len(imageConfig) == 0 {
		t.Fatal("invalid installed native Guard worker OCI config bytes")
	}
	result.imageConfig = imageConfig
	result.backend = openNativeGuardWorkerRegistry(t, result.oci.Origin)
	for _, image := range []nativeGuardWorkerOCIImage{result.oci.Carrier, result.oci.Payload} {
		ref, err := spec.ParseImage(image.Reference)
		if err != nil || ref.Registry != result.backend.Host() || ref.Repository != image.Repository || ref.Digest != image.ManifestDigest {
			t.Fatal("installed native Guard worker image reference does not match the pinned Zot manifest")
		}
	}

	ownerPath := os.Getenv(nativeGuardOwnerPinFile)
	var owner struct {
		Origin string `json:"origin"`
	}
	decodeNativeGuardWorkerPin(t, ownerPath, "delivery owner pin", &owner)
	if !validNativeGuardWorkerHTTPS(owner.Origin, "10.0.2.2") {
		t.Fatal("native Guard worker requires the protected delivery owner on the guest-reachable HTTPS address")
	}
	result.ownerOrigin = owner.Origin
	result.ownerCA = readNativeGuardWorkerFile(t, os.Getenv(nativeGuardOwnerCAFile), "delivery owner CA", 64<<10)
	decodeNativeGuardWorkerPin(t, filepath.Join(filepath.Dir(ownerPath), "projection-pin.json"), "measured Projection pin", &result.projection)
	projection := result.projection
	endpoint := vaultkv.Endpoint{Origin: projection.Origin, KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth}
	if endpoint.Validate() != nil || !workloaddelivery.ValidMaterialDigest(projection.ProfileDigest) ||
		!workloaddelivery.ValidMaterialDigest(projection.ACLDigest) {
		t.Fatal("native Guard worker requires the installed Vault origin, profile and Projection ACL")
	}
	return &result
}

func openNativeGuardWorkerRegistry(t *testing.T, installedOrigin string) *registry.OCIBackend {
	t.Helper()
	directory := os.Getenv(nativeGuardOCIRendererDir)
	if !filepath.IsAbs(directory) {
		t.Fatal("native Guard worker requires an absolute Zot renderer credential directory")
	}
	origin := readNativeGuardWorkerFile(t, filepath.Join(directory, "origin"), "Zot renderer origin", 4096)
	if string(origin) != installedOrigin {
		t.Fatal("Zot renderer origin differs from the installed OCI origin")
	}
	ca := readNativeGuardWorkerFile(t, filepath.Join(directory, "ca.pem"), "Zot renderer CA", 64<<10)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid Zot renderer CA")
	}
	username := readNativeGuardWorkerFile(t, filepath.Join(directory, "username"), "Zot renderer username", 1024)
	if string(username) != "d6-renderer" {
		t.Fatal("native Guard worker requires the separate Zot renderer role")
	}
	password := readNativeGuardWorkerFile(t, filepath.Join(directory, "password"), "Zot renderer password", 4096)
	defer clear(password)
	backend, err := registry.NewOCIBackend(registry.OCIConfig{
		Origin: installedOrigin, RootCAs: roots, Timeout: 4 * time.Second,
		Username: string(username), Password: string(password),
	})
	if err != nil {
		t.Fatal("cannot configure the stock OCI backend with its private renderer role")
	}
	t.Cleanup(backend.Close)
	return backend
}

func (w *nativeGuardWorkerInputs) verifyLaunch(t *testing.T, image registry.LaunchImage, argv []string) {
	t.Helper()
	payload := w.oci.Payload
	if image.Reference != payload.Reference || image.Platform != platform || image.ManifestDigest != payload.ManifestDigest ||
		image.ConfigDigest != payload.ConfigDigest || !bytes.Equal(image.Config, w.imageConfig) {
		t.Fatal("stock OCI readback differs from the pinned native Guard worker payload")
	}
	if !slices.Equal(argv, slices.Concat(w.oci.Workload.Command, w.oci.Workload.Args)) {
		t.Fatal("stock OCI launch resolution changed the native Guard worker's literal argv")
	}
}

func readNativeGuardWorkerFile(t *testing.T, path, name string, limit int) []byte {
	t.Helper()
	if !filepath.IsAbs(path) {
		t.Fatalf("native Guard worker requires the absolute path of its private %s", name)
	}
	raw, err := trustedfile.Read(path, limit, true)
	if err != nil || len(raw) == 0 {
		t.Fatalf("cannot read private native Guard worker %s", name)
	}
	return raw
}

func decodeNativeGuardWorkerPin(t *testing.T, path, name string, value any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(readNativeGuardWorkerFile(t, path, name, 16<<10)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatalf("invalid native Guard worker %s", name)
	}
}

func validNativeGuardWorkerHTTPS(origin, host string) bool {
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	return err == nil && port > 0 && origin == "https://"+host+":"+strconv.FormatUint(port, 10)
}

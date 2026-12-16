package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOCIBackendBearerDoesNotFollowRedirects(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	const token = "header.payload.signature"
	var sourceCalls atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sourceCalls.Add(1)
		if r.URL.Path == "/redirect" || r.Method != http.MethodGet ||
			!slices.Equal(r.Header.Values("Authorization"), []string{"Bearer " + token}) {
			t.Error("unexpected OCI bearer request")
		}
		location := "/redirect"
		if strings.Contains(r.URL.Path, "/blobs/") {
			location = target.URL + "/redirect"
		}
		http.Redirect(w, r, location, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	roots := x509.NewCertPool()
	roots.AddCert(source.Certificate())
	roots.AddCert(target.Certificate())
	config := OCIConfig{Origin: source.URL, RootCAs: roots, BearerToken: func(context.Context) (string, error) { return token, nil }}
	backend, err := NewOCIBackend(config)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	for _, kind := range []string{"manifests", "blobs"} {
		if _, _, result := backend.read(t.Context(), testOCIRepo, kind, ociDescriptor{digest: testOCILayerDigest}); result != ociUnavailable {
			t.Errorf("redirect from %s returned %q", kind, result)
		}
	}
	if targetCalls.Load() != 0 || sourceCalls.Load() != 2 {
		t.Fatal("the backend followed a redirect")
	}
	wrongHost := strings.TrimPrefix(target.URL, "https://")
	if _, err := backend.ReadLaunchImage(t.Context(), wrongHost+"/"+testOCIRepo+"@"+testOCILayerDigest, "linux/amd64"); !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("unconfigured origin returned %v", err)
	}
	if targetCalls.Load() != 0 || sourceCalls.Load() != 2 {
		t.Fatal("the backend sent a request for an unconfigured origin")
	}

	for _, credentials := range []struct {
		token string
		err   error
	}{
		{"", io.EOF}, {"", nil}, {"header.payload.signature\r\nInjected", nil},
		{strings.Repeat("a", maxBearerTokenSize) + ".p.s", nil},
	} {
		config.BearerToken = func(context.Context) (string, error) { return credentials.token, credentials.err }
		invalid, err := NewOCIBackend(config)
		if err != nil {
			t.Fatal(err)
		}
		_, _, result := invalid.read(t.Context(), testOCIRepo, "manifests", ociDescriptor{digest: testOCILayerDigest})
		invalid.Close()
		if result != ociUnavailable || sourceCalls.Load() != 2 {
			t.Fatal("an invalid bearer credential allowed a request")
		}
	}
	config.Username, config.Password = "restricted", "fixture-read-only"
	if backend, err := NewOCIBackend(config); backend != nil || err == nil {
		t.Fatal("the backend accepted Basic and Bearer authentication together")
	}
}

func TestOCIBackendResolvesIndexedPlatformsAndLaunch(t *testing.T) {
	f := newOCIFixture(t)
	amdConfig, amdManifest := f.image("amd64", "", map[string]any{
		"Entrypoint": nil, "Cmd": []string{"/bin/amd64", "--port=8080"},
	})
	armConfig, armManifest := f.image("arm64", "", map[string]any{
		"Entrypoint": []string{"/bin/arm64"}, "Cmd": []string{},
	})
	index := f.index(
		f.platform(armManifest, "arm64", "v8"),
		f.platform(amdManifest, "amd64", ""),
		map[string]any{"mediaType": "application/unsupported", "digest": strings.Repeat("x", 64), "size": 42,
			"platform": map[string]string{"os": "unknown", "architecture": "unknown"}},
	)
	item := manifestItem{ItemID: "one", Repository: testOCIRepo, Digest: index}
	profile := PlatformProfile{Platforms: []string{"linux/amd64", "linux/arm64/v8"}}
	requested := time.Now()
	result := f.backend.Check(t.Context(), item, profile)
	if _, err := result.verify(index, profile, requested, time.Now()); err != nil {
		t.Fatalf("index response is not usable by the Iori client: %+v: %v", result, err)
	}
	if result.ItemID != item.ItemID || *result.MediaType != imageIndexType ||
		result.Platforms[0].ConfigDigest != amdConfig || result.Platforms[0].ManifestDigest != amdManifest ||
		result.Platforms[1].ConfigDigest != armConfig || result.Platforms[1].ManifestDigest != armManifest {
		t.Fatalf("wrong OCI platform evidence: %+v", result.Platforms)
	}
	f.checkPaths(t, ociTestPath("manifests", index), ociTestPath("manifests", amdManifest),
		ociTestPath("blobs", amdConfig), ociTestPath("manifests", armManifest), ociTestPath("blobs", armConfig))
}

func TestOCIBackendReadLaunchImage(t *testing.T) {
	fixture := newOCIFixture(t)
	amdConfig, amdManifest := fixture.image("amd64", "", map[string]any{"Entrypoint": []string{"/bin/amd"}})
	_, armManifest := fixture.image("arm64", "", map[string]any{"Entrypoint": []string{"/bin/arm"}})
	index := fixture.index(fixture.platform(armManifest, "arm64", ""), fixture.platform(amdManifest, "amd64", ""))
	ref := fixture.backend.Host() + "/" + testOCIRepo + "@" + index
	image, err := fixture.backend.ReadLaunchImage(t.Context(), ref, "linux/amd64")
	if err != nil || image.Reference != ref || image.Platform != "linux/amd64" ||
		image.ManifestDigest != amdManifest || image.ConfigDigest != amdConfig || ociDigest(image.Config) != amdConfig {
		t.Fatalf("wrong verified image metadata: %+v: %v", image, err)
	}
	fixture.checkPaths(t, ociTestPath("manifests", index), ociTestPath("manifests", amdManifest), ociTestPath("blobs", amdConfig))
	if _, err := fixture.backend.ReadLaunchImage(t.Context(), ref, "linux/386"); !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("missing indexed platform returned %v", err)
	}
	if _, err := fixture.backend.ReadLaunchImage(t.Context(), "different.test/"+testOCIRepo+"@"+index, "linux/amd64"); !errors.Is(err, ErrInvalidLaunch) {
		t.Fatalf("different origin returned %v", err)
	}
	for _, path := range []string{ociTestPath("manifests", amdManifest), ociTestPath("blobs", amdConfig)} {
		fixture.mu.Lock()
		original := fixture.objects[path]
		modified := original
		modified.raw = append([]byte{}, original.raw...)
		modified.raw[0] ^= 1
		fixture.objects[path] = modified
		fixture.mu.Unlock()
		if image, err := fixture.backend.ReadLaunchImage(t.Context(), ref, "linux/amd64"); !errors.Is(err, ErrUnavailable) || len(image.Config) != 0 {
			t.Errorf("divergent OCI bytes at %s returned %v", path, err)
		}
		fixture.mu.Lock()
		fixture.objects[path] = original
		fixture.mu.Unlock()
	}
}

func TestOCIBackendLaunchOverridesAreIndependent(t *testing.T) {
	for _, tt := range []struct {
		name          string
		config        map[string]any
		command, args *stringValues
		want          string
	}{
		{"omitted entrypoint uses Cmd", map[string]any{"Cmd": []string{"/bin/app"}}, nil, nil, ociConfirmed},
		{"explicit empty args removes Cmd", map[string]any{"Cmd": []string{"/bin/app"}}, nil, &stringValues{[]string{}}, ociMismatch},
		{"entrypoint survives explicit empty args", map[string]any{"Entrypoint": []string{"/bin/app"}, "Cmd": []string{"--flag"}}, nil, &stringValues{[]string{}}, ociConfirmed},
		{"explicit command replaces image entrypoint", map[string]any{"Entrypoint": []string{""}}, &stringValues{[]string{"/bin/explicit"}}, nil, ociConfirmed},
		{"explicit args become argv when entrypoint absent", nil, nil, &stringValues{[]string{"/bin/explicit"}}, ociConfirmed},
		{"empty first element cannot fall through", map[string]any{"Entrypoint": []string{""}, "Cmd": []string{"/bin/app"}}, nil, nil, ociMismatch},
		{"malformed unoverridden Cmd cannot be used", map[string]any{"Entrypoint": []string{"/bin/app"}, "Cmd": []any{nil}}, nil, nil, ociMismatch},
		{"args override cannot hide malformed Cmd", map[string]any{"Entrypoint": []string{"/bin/app"}, "Cmd": "invalid"}, nil, &stringValues{[]string{}}, ociMismatch},
		{"command override cannot hide malformed Entrypoint", map[string]any{"Entrypoint": "invalid"}, &stringValues{[]string{"/bin/app"}}, nil, ociMismatch},
		{"NUL in args cannot be passed", map[string]any{"Entrypoint": []string{"/bin/app"}}, nil, &stringValues{[]string{"bad\x00arg"}}, ociMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newOCIFixture(t)
			config, manifest := f.image("amd64", "", tt.config)
			item := manifestItem{ItemID: "check", Repository: testOCIRepo, Digest: manifest, Command: tt.command, Args: tt.args}
			result := f.backend.Check(t.Context(), item, PlatformProfile{Platforms: []string{"linux/amd64"}})
			assertOCIOutcome(t, result, tt.want)
			f.checkPaths(t, ociTestPath("manifests", manifest), ociTestPath("blobs", config))
		})
	}
}

func TestOCIBackendValidatesLayerMetadataWithoutFetchingLayers(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	twoLayers := append(standardOCITestLayers(), ociTestLayer("application/vnd.oci.image.layer.v1.tar", digest, 1024)...)
	for _, tt := range []struct {
		name, want string
		layer      any
		root       any
		readConfig bool
	}{
		{"valid compressed layer", ociConfirmed, ociTestLayer("application/vnd.oci.image.layer.v1.tar+gzip", testOCILayerDigest, 1<<30),
			ociTestRoot("layers", []string{digest}), true},
		{"uncompressed layers match positional diff IDs", ociConfirmed, twoLayers,
			ociTestRoot("layers", []string{testOCILayerDigest, digest}), true},
		{"uncompressed layer digest differs", ociMismatch, standardOCITestLayers(),
			ociTestRoot("layers", []string{digest}), true},
		{"uncompressed layer diff IDs in reverse order", ociMismatch, twoLayers,
			ociTestRoot("layers", []string{digest, testOCILayerDigest}), true},
		{"valid layerless image", ociConfirmed, []any{}, ociTestRoot("layers", []string{}), true},
		{"missing layers", ociMismatch, nil, ociTestRoot("layers", []string{digest}), false},
		{"null layers", ociMismatch, json.RawMessage("null"), ociTestRoot("layers", []string{digest}), false},
		{"non-descriptor layer", ociMismatch, []any{"layer"}, ociTestRoot("layers", []string{digest}), false},
		{"unknown layer type", ociMismatch, ociTestLayer("text/plain", testOCILayerDigest, 512),
			ociTestRoot("layers", []string{digest}), false},
		{"layer digest malformed", ociMismatch, ociTestLayer("application/vnd.oci.image.layer.v1.tar", "sha256:invalid", 512),
			ociTestRoot("layers", []string{digest}), false},
		{"layer size absent", ociMismatch, []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": testOCILayerDigest}},
			ociTestRoot("layers", []string{digest}), false},
		{"layer size negative", ociMismatch, ociTestLayer("application/vnd.oci.image.layer.v1.tar", testOCILayerDigest, -1),
			ociTestRoot("layers", []string{digest}), false},
		{"rootfs omitted", ociMismatch, standardOCITestLayers(), nil, true},
		{"rootfs type wrong", ociMismatch, standardOCITestLayers(), ociTestRoot("archive", []string{digest}), true},
		{"diff IDs omitted", ociMismatch, standardOCITestLayers(), map[string]any{"type": "layers"}, true},
		{"diff IDs null", ociMismatch, standardOCITestLayers(), ociTestRoot("layers", nil), true},
		{"diff ID null", ociMismatch, standardOCITestLayers(), ociTestRoot("layers", []any{nil}), true},
		{"diff ID invalid", ociMismatch, standardOCITestLayers(), ociTestRoot("layers", []string{"sha256:bad"}), true},
		{"diff ID missing", ociMismatch, standardOCITestLayers(), ociTestRoot("layers", []string{}), true},
		{"diff ID extra", ociMismatch, standardOCITestLayers(), ociTestRoot("layers", []string{digest, testOCILayerDigest}), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newOCIFixture(t)
			image := map[string]any{"os": "linux", "architecture": "amd64", "config": map[string]any{"Cmd": []string{"/bin/app"}}}
			if tt.root != nil {
				image["rootfs"] = tt.root
			}
			config, manifest := f.storeImage(image, tt.layer)
			item := manifestItem{ItemID: "check", Repository: testOCIRepo, Digest: manifest}
			result := f.backend.Check(t.Context(), item, PlatformProfile{Platforms: []string{"linux/amd64"}})
			assertOCIOutcome(t, result, tt.want)
			paths := []string{ociTestPath("manifests", manifest)}
			if tt.readConfig {
				paths = append(paths, ociTestPath("blobs", config))
			}
			f.checkPaths(t, paths...)
		})
	}
}

func TestOCIBackendRefusesUnconfirmedMetadata(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		setup      func(f *ociFixture, manifest, config string) string
		requests   int
	}{
		{"ambiguous index", ociMismatch, func(f *ociFixture, manifest, _ string) string {
			child := f.platform(manifest, "amd64", "")
			return f.index(child, child)
		}, 1},
		{"child length differs from index", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			child := f.platform(manifest, "amd64", "")
			child["size"] = child["size"].(int) + 1
			return f.index(child)
		}, 2},
		{"wrong child platform", ociMismatch, func(f *ociFixture, _, _ string) string {
			_, child := f.image("arm64", "", map[string]any{"Cmd": []string{"/bin/app"}})
			return f.index(f.platform(child, "amd64", ""))
		}, 3},
		{"wrong child content type", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			path := ociTestPath("manifests", manifest)
			wrong := f.objects[path]
			wrong.mediaType = imageIndexType
			f.objects[path] = wrong
			return f.index(f.platform(manifest, "amd64", ""))
		}, 2},
		{"root response digest mismatch", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			path := ociTestPath("manifests", manifest)
			f.objects[path] = ociTestResponse{mediaType: imageManifestType, raw: []byte("{}")}
			return manifest
		}, 1},
		{"config body sha mismatch", ociUnavailable, func(f *ociFixture, manifest, config string) string {
			path := ociTestPath("blobs", config)
			item := f.objects[path]
			item.raw = slices.Clone(item.raw)
			item.raw[len(item.raw)-1] = ' '
			f.objects[path] = item
			return manifest
		}, 2},
		{"missing exact manifest", ociMismatch, func(f *ociFixture, manifest, _ string) string {
			delete(f.objects, ociTestPath("manifests", manifest))
			return manifest
		}, 1},
		{"401 authentication problem", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			f.objects[ociTestPath("manifests", manifest)] = ociTestResponse{status: http.StatusUnauthorized}
			return manifest
		}, 1},
		{"404 hides permission problem", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			f.objects[ociTestPath("manifests", manifest)] = ociTestResponse{status: http.StatusNotFound, raw: []byte(`{"errors":[{"code":"DENIED"}]}`)}
			return manifest
		}, 1},
		{"redirect refused", ociUnavailable, func(f *ociFixture, manifest, _ string) string {
			f.objects[ociTestPath("manifests", manifest)] = ociTestResponse{status: http.StatusFound, location: "/unexpected"}
			return manifest
		}, 1},
		{"duplicate critical field", ociMismatch, func(f *ociFixture, _, _ string) string {
			return f.add("manifests", imageManifestType, []byte(`{"schemaVersion":2,"schemaVersion":2,"layers":[]}`))
		}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newOCIFixture(t)
			config, manifest := f.image("amd64", "", map[string]any{"Cmd": []string{"/bin/app"}})
			item := manifestItem{ItemID: "check", Repository: testOCIRepo, Digest: tt.setup(f, manifest, config)}
			result := f.backend.Check(t.Context(), item, PlatformProfile{Platforms: []string{"linux/amd64"}})
			assertOCIOutcome(t, result, tt.want)
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.paths) != tt.requests {
				t.Fatalf("requested paths %v, want %d calls", f.paths, tt.requests)
			}
		})
	}
}

func TestOCIBackendRejectsOutOfScopeInputsBeforeIO(t *testing.T) {
	f := newOCIFixture(t)
	_, manifest := f.image("amd64", "", nil)
	profile := PlatformProfile{Platforms: []string{"linux/amd64"}}
	for _, repo := range []string{"../other", "tenant/../other", "tenant/image%2fother", "https://other.test/repo", "tenant/image:tag"} {
		assertOCIOutcome(t, f.backend.Check(t.Context(), manifestItem{Repository: repo, Digest: manifest}, profile), ociUnavailable)
	}
	profile.TrustedBuild = &TrustedBuildPolicy{ID: "trusted", Revision: "1"}
	item := manifestItem{Repository: testOCIRepo, Digest: manifest}
	assertOCIOutcome(t, f.backend.Check(t.Context(), item, profile), ociUnavailable)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assertOCIOutcome(t, f.backend.Check(ctx, item, PlatformProfile{Platforms: []string{"linux/amd64"}}), ociUnavailable)
	f.checkPaths(t)
}

const (
	testOCIRepo        = "tenant/verified"
	testOCILayerDigest = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

type ociTestResponse struct {
	mediaType, location string
	status              int
	raw                 []byte
}

type ociFixture struct {
	t       *testing.T
	backend *OCIBackend
	objects map[string]ociTestResponse
	mu      sync.Mutex
	paths   []string
}

func newOCIFixture(t *testing.T) *ociFixture {
	t.Helper()
	f := &ociFixture{t: t, objects: make(map[string]ociTestResponse)}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	backend, err := NewOCIBackend(OCIConfig{
		Origin: server.URL, RootCAs: roots, Timeout: 2 * time.Second, Username: "restricted", Password: "fixture-read-only",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.Close)
	f.backend = backend
	return f
}

func (f *ociFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	response, known := f.objects[r.URL.Path]
	f.mu.Unlock()
	username, password, basic := r.BasicAuth()
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || !strings.HasPrefix(r.URL.Path, "/v2/"+testOCIRepo+"/") ||
		username != "restricted" || password != "fixture-read-only" || !basic {
		f.t.Error("unexpected OCI request")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if strings.Contains(r.URL.Path, "/manifests/") && r.Header.Get("Accept") != imageManifestType+", "+imageIndexType {
		f.t.Error("OCI manifest request omitted required media types")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !known {
		response = ociTestResponse{status: http.StatusNotFound, mediaType: "application/json",
			raw: []byte(`{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`)}
	}
	if response.status == 0 {
		response.status = http.StatusOK
	}
	if response.mediaType != "" {
		w.Header().Set("Content-Type", response.mediaType)
	}
	if response.location != "" {
		w.Header().Set("Location", response.location)
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.raw)
}

func (f *ociFixture) checkPaths(t *testing.T, expected ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.paths, expected) {
		t.Fatalf("requested paths %v, want %v", f.paths, expected)
	}
}

func (f *ociFixture) image(architecture, variant string, launch map[string]any) (configDigest, manifestDigest string) {
	image := map[string]any{
		"os": "linux", "architecture": architecture, "rootfs": ociTestRoot("layers", []string{testOCILayerDigest}),
	}
	if variant != "" {
		image["variant"] = variant
	}
	if launch != nil {
		image["config"] = launch
	}
	return f.storeImage(image, standardOCITestLayers())
}

func (f *ociFixture) storeImage(image map[string]any, layers any) (configDigest, manifestDigest string) {
	raw := f.encode(image)
	configDigest = f.add("blobs", "application/octet-stream", raw)
	manifest := map[string]any{
		"schemaVersion": 2, "mediaType": imageManifestType,
		"config": map[string]any{"mediaType": ociConfigType, "digest": configDigest, "size": len(raw)},
	}
	if layers != nil {
		manifest["layers"] = layers
	}
	manifestDigest = f.add("manifests", imageManifestType, f.encode(manifest))
	return configDigest, manifestDigest
}

func standardOCITestLayers() []map[string]any {
	return ociTestLayer("application/vnd.oci.image.layer.v1.tar", testOCILayerDigest, 1024)
}

func ociTestLayer(mediaType, digest string, size int64) []map[string]any {
	return []map[string]any{{"mediaType": mediaType, "digest": digest, "size": size}}
}

func ociTestRoot(kind string, diffIDs any) map[string]any {
	return map[string]any{"type": kind, "diff_ids": diffIDs}
}

func (f *ociFixture) index(manifests ...map[string]any) string {
	return f.add("manifests", imageIndexType, f.encode(map[string]any{
		"schemaVersion": 2, "mediaType": imageIndexType, "manifests": manifests,
	}))
}

func (f *ociFixture) platform(digest, architecture, variant string) map[string]any {
	platform := map[string]string{"os": "linux", "architecture": architecture}
	if variant != "" {
		platform["variant"] = variant
	}
	return map[string]any{
		"mediaType": imageManifestType, "digest": digest, "platform": platform,
		"size": len(f.objects[ociTestPath("manifests", digest)].raw),
	}
}

func (f *ociFixture) encode(value map[string]any) []byte {
	f.t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *ociFixture) add(kind, mediaType string, raw []byte) string {
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	f.objects[ociTestPath(kind, digest)] = ociTestResponse{mediaType: mediaType, raw: raw}
	return digest
}

func ociTestPath(kind, digest string) string { return "/v2/" + testOCIRepo + "/" + kind + "/" + digest }

func assertOCIOutcome(t *testing.T, result manifestResult, wanted string) {
	t.Helper()
	if result.Result != wanted {
		t.Fatalf("result = %+v, want %s", result, wanted)
	}
	if wanted != ociConfirmed && (result.Digest != nil || result.MediaType != nil || result.MeasuredAt != nil ||
		result.Platforms != nil || result.Provenance != nil) {
		t.Fatalf("negative OCI result included metadata: %+v", result)
	}
}

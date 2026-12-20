// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"archive/tar"
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/compression"
	"github.com/google/go-containerregistry/pkg/name"
	ociregistry "github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type registryRoundTripFunc func(*http.Request) (*http.Response, error)

func (f registryRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newFixtureOCIRegistry() http.Handler {
	return ociregistry.New(ociregistry.WithReferrersSupport(true), ociregistry.Logger(log.New(io.Discard, "", 0)))
}

func TestRegistryTransportPinsRegistryRepositoryMethodAndTokenScope(t *testing.T) {
	repo := "iori/apps/" + fixtureAccount + "--" + fixtureApplication
	digest := "sha256:" + strings.Repeat("a", 64)
	host := destinationHost
	ref, err := name.NewDigest(host+"/"+repo+"@"+digest, name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	manifest := "/v2/" + repo + "/manifests/" + digest
	uploads := "/v2/" + repo + "/blobs/uploads/"
	token := zotTokenRealmPath + "?service=" + zotTokenService + "&scope=repository:" + repo + ":"
	for _, tc := range []struct {
		label, method, endpoint string
		write, allowed          bool
	}{
		{"registry ping", "GET", "https://" + host + "/v2/", true, true},
		{"exact readback", "GET", "https://" + host + manifest, false, true},
		{"authorized publish", "PUT", "https://" + host + manifest, true, true},
		{"read credential cannot publish", "PUT", "https://" + host + manifest, false, false},
		{"delete denied", "DELETE", "https://" + host + manifest, true, false},
		{"wrong manifest digest", "PUT", "https://" + host + strings.Replace(manifest, digest, strings.Repeat("a", 64), 1), true, false},
		{"foreign upload location", "PATCH", "https://foreign.example:5000" + uploads + "id", true, false},
		{"same hostname wrong port", "PATCH", "https://" + zotTokenService + ":5001" + uploads + "id", true, false},
		{"plaintext upload location", "PATCH", "http://" + host + uploads + "id", true, false},
		{"foreign repository upload location", "PATCH", "https://" + host + strings.Replace(uploads, repo, repo+"-other", 1) + "id", true, false},
		{"registry-relative escaping path", "PATCH", "https://" + host + uploads + "%2e%2e", true, false},
		{"cross mount disallowed", "POST", "https://" + host + uploads + "?from=unrelated&mount=" + digest, true, false},
		{"exact upload", "PATCH", "https://" + host + uploads + "id", true, true},
		{"wrong token path", "GET", "https://" + host + "/unexpected?service=" + zotTokenService, true, false},
		{"wrong registry token service", "GET", "https://" + host + strings.Replace(token, zotTokenService, "wrong", 1) + "push,pull", true, false},
		{"read route asks for write token", "GET", "https://" + host + token + "push,pull", false, false},
		{"token read scope", "GET", "https://" + host + token + "pull", false, true},
		{"token publish scope", "GET", "https://" + host + token + "push,pull", true, true},
		{"additional repository token scope", "GET", "https://" + host + token + "push,pull&scope=repository:other:pull", true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch req.URL.Path {
			case "/v2/":
			case zotTokenRealmPath:
				req.SetBasicAuth("zot", "fixture-projected")
			default:
				req.Header.Set("Authorization", "Bearer fixture-bearer")
			}
			var sent bool
			guard := registryTransport{ref: ref, write: tc.write, publisherRegistry: publisherRegistry{
				host: host, tokenService: zotTokenService,
				http: registryRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					sent = true
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
				}),
			}}
			res, err := guard.RoundTrip(req)
			if res != nil {
				_ = res.Body.Close()
			}
			if sent != tc.allowed || (err == nil) != tc.allowed {
				t.Fatalf("sent=%t error=%v, want allowed=%t", sent, err, tc.allowed)
			}
		})
	}
}

func TestApplicationCopyPreservesOCIAndUsesExactZotTokenScope(t *testing.T) {
	var archive bytes.Buffer
	tarWriter := tar.NewWriter(&archive)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "fixture", Mode: 0400, Size: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	layers := []v1.Layer{static.NewLayer(archive.Bytes(), types.OCIUncompressedLayer)}
	for _, format := range []struct {
		compression compression.Compression
		mediaType   types.MediaType
	}{
		{compression.GZip, types.OCILayer},
		{compression.ZStd, types.OCILayerZStd},
	} {
		layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(archive.Bytes())), nil
		}, tarball.WithCompression(format.compression), tarball.WithMediaType(format.mediaType), tarball.WithCompressedCaching)
		if err != nil {
			t.Fatal(err)
		}
		layers = append(layers, layer)
	}
	base := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), types.OCIConfigJSON)
	base, err := mutate.ConfigFile(base, &v1.ConfigFile{OS: "linux", Architecture: "amd64", RootFS: v1.RootFS{Type: "layers"}})
	if err != nil {
		t.Fatal(err)
	}
	image, err := mutate.AppendLayers(base, layers...)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := image.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + hashBytes(manifest)
	layerPaths := map[string]bool{}
	for _, layer := range layers {
		hash, err := layer.Digest()
		if err != nil {
			t.Fatal(err)
		}
		layerPaths["/v2/"+fixtureRepository+"/blobs/"+hash.String()] = true
	}
	var sourceReads atomic.Int32
	sourceRegistry := newFixtureOCIRegistry()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/v2/"+fixtureRepository+"/blobs/") {
			w.Header().Set("Content-Type", "application/octet-stream")
			if layerPaths[req.URL.Path] {
				sourceReads.Add(1)
			}
		}
		if req.Header.Get("Authorization") != "" {
			t.Error("source received a destination credential")
		}
		sourceRegistry.ServeHTTP(w, req)
	}))
	defer source.Close()
	src := strings.TrimPrefix(source.URL, "https://")
	sourceTrust := x509.NewCertPool()
	sourceTrust.AddCert(source.Certificate())
	srcRegistry, closeSource := openPublisherRegistry(src, "", sourceTrust, authn.Anonymous)
	defer closeSource()
	sourceImage := src + "/" + fixtureRepository + "@" + digest
	if err := srcRegistry.pushImage(t.Context(), sourceImage, digest, image); err != nil {
		t.Fatal(err)
	}

	const (
		token  = "fixture-projected"
		bearer = "fixture-zot-token"
	)
	repo := "iori/apps/" + fixtureAccount + "--" + fixtureApplication
	var exchanges atomic.Int32
	zotRegistry := newFixtureOCIRegistry()
	zot := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v2/":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=%q,service=%q", "https://"+req.Host+zotTokenRealmPath, zotTokenService))
			w.WriteHeader(http.StatusUnauthorized)
		case zotTokenRealmPath:
			username, password, _ := req.BasicAuth()
			scope := req.URL.Query().Get("scope")
			if username != "zot" || password != token ||
				(scope != "repository:"+repo+":pull" && scope != "repository:"+repo+":push,pull") {
				t.Error("token exchange did not use the exact identity and repository")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			exchanges.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, "{\"token\":%q}", bearer)
		default:
			if req.Header.Get("Authorization") != "Bearer "+bearer ||
				!strings.HasPrefix(req.URL.Path, "/v2/"+repo+"/") || req.URL.Query().Has("from") {
				t.Error("registry request escaped the repository or lacked the scoped identity")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			zotRegistry.ServeHTTP(w, req)
		}
	}))
	defer zot.Close()

	dest := strings.TrimPrefix(zot.URL, "https://")
	zotTrust := x509.NewCertPool()
	zotTrust.AddCert(zot.Certificate())
	registry, closeZot := openPublisherRegistry(dest, zotTokenService, zotTrust, authn.FromConfig(authn.AuthConfig{Username: "zot", Password: token}))
	defer closeZot()

	target := subject{source: sourceImage, image: dest + "/" + repo + "@" + digest, digest: digest}
	config, err := verifyApplicationSource(t.Context(), src, target, sourceTrust)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := srcRegistry.applicationImage(t.Context(), target, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.pushImage(t.Context(), target.image, target.digest, approved); err != nil {
		t.Fatal(err)
	}
	copied, err := registry.readManifest(t.Context(), target.image, target.digest)
	if err != nil {
		t.Fatal(err)
	}
	if string(copied.Manifest) != string(manifest) || sourceReads.Load() != int32(len(layers)) || exchanges.Load() != 2 {
		t.Fatalf("unexpected manifest, layer reads or token exchanges. reads=%d exchanges=%d", sourceReads.Load(), exchanges.Load())
	}

	otherRoots := x509.NewCertPool()
	unknownRegistry, closeUnknown := openPublisherRegistry(dest, zotTokenService, otherRoots, authn.Anonymous)
	defer closeUnknown()
	if _, err := unknownRegistry.readManifest(t.Context(), target.image, target.digest); err == nil {
		t.Fatal("readback accepted an untrusted Zot server")
	}
}

func TestRegistryReadRejectsRedirectToTheSameRegistry(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	var redirected atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/iori/fixture/manifests/" + digest:
			http.Redirect(w, r, "/v2/iori/fixture/blobs/"+digest, http.StatusTemporaryRedirect)
		default:
			redirected.Add(1)
			_, _ = io.WriteString(w, "unexpected network request")
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	host := strings.TrimPrefix(server.URL, "https://")
	registry, closeRegistry := openPublisherRegistry(host, "", roots, authn.Anonymous)
	defer closeRegistry()
	if _, err := registry.readManifest(t.Context(), host+"/iori/fixture@"+digest, digest); err == nil || redirected.Load() != 0 {
		t.Fatal("followed a manifest redirect")
	}
}

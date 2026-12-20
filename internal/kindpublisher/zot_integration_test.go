// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

// Exercise native image copy and the pinned signature tools against Zot and
// the shipped repository policy using a local OIDC issuer.
func TestPinnedZotCosignRoundTrip(t *testing.T) {
	zot := os.Getenv("IORI_TEST_ZOT_2_1_24")
	cosign := os.Getenv("IORI_TEST_COSIGN_3_1_6")
	skopeo := os.Getenv("IORI_TEST_SKOPEO")
	layout := os.Getenv("IORI_TEST_IMPORT_LAYOUT")
	if zot == "" || cosign == "" || skopeo == "" || layout == "" {
		t.Skip("requires local test tools and OCI import layout")
	}
	for _, path := range []string{zot, cosign, skopeo, layout} {
		if !filepath.IsAbs(path) {
			t.Fatal("tool paths must be absolute")
		}
	}
	root := t.TempDir()
	write := func(path string, body []byte) string {
		path = filepath.Join(root, path)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	addr := fixture.Listener.Addr().String()
	leaf := fixture.TLS.Certificates[0]
	fixture.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	der, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err := os.Mkdir(filepath.Join(root, "public"), 0700); err != nil {
		t.Fatal(err)
	}
	certFile := write("public/ca.crt", cert)
	_, port, _ := strings.Cut(addr, ":")
	issuer := newZotFixtureIssuer(t)
	httpConfig := map[string]any{"address": "127.0.0.1", "port": port, "tls": map[string]string{"cert": certFile, "key": keyFile}}
	issuer.configure(t, addr, write("issuer-ca.crt", issuer.caPEM()), httpConfig)
	config, _ := json.Marshal(map[string]any{
		"distSpecVersion": "1.1.1",
		"storage":         map[string]any{"rootDirectory": filepath.Join(root, "storage")},
		"http":            httpConfig,
		"log":             map[string]string{"level": "error"},
	})
	runtime, cancel := context.WithCancel(t.Context())
	defer cancel()
	proc := exec.CommandContext(runtime, zot, "serve", write("registry.json", config))
	proc.Dir = root
	proc.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root}
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = proc.Wait() }()
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(cert)
	client := http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(15 * time.Second)
	for {
		res, err := client.Get("https://" + addr + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("local Zot did not become ready")
		}
		time.Sleep(100 * time.Millisecond)
	}
	index, err := os.ReadFile(filepath.Join(layout, "index.json"))
	var single struct{ Manifests []struct{ Digest string } }
	if err != nil || json.Unmarshal(index, &single) != nil || len(single.Manifests) != 1 {
		t.Fatal("expected one OCI descriptor")
	}
	digest := single.Manifests[0].Digest
	source, err := carrierImage(layout, digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, annotation := range []string{"", applicationAnnotation} {
		testName := "carrier"
		sa, audience, repositoryName := "application-publisher", carrierAudience, "iori/system/"+carrierName
		if annotation != "" {
			testName = "app"
			sa, audience = fixtureAccount+"--"+fixtureApplication, applicationAudience
			repositoryName = "iori/apps/" + sa
		}
		t.Run(testName, func(t *testing.T) {
			dir := t.TempDir()
			token := issuer.token(t, sa, audience)
			auth := authn.FromConfig(authn.AuthConfig{Username: "zot", Password: token})
			zotRegistry, closeZot := openPublisherRegistry(addr, zotTokenService, trust, auth)
			defer closeZot()
			key := newTestPublisherKey(t)
			publisher := imagePublisher{key: key, zot: zotRegistry}
			oracle := newCosignOracle(t, cosign, dir, certFile, key)
			authFile := filepath.Join(dir, "config.json")
			basic := base64.StdEncoding.EncodeToString([]byte("zot:" + token))
			raw := fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, addr, basic)
			if err := os.WriteFile(authFile, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			repository := addr + "/" + repositoryName
			target := subject{digest: digest, image: repository + "@" + digest, referenceAnnotation: annotation}
			writeRef := target.image
			if annotation == "" {
				writeRef = repository + ":carrier-" + strings.TrimPrefix(digest, "sha256:")
			}
			foreign := strings.Replace(repository, repositoryName, "iori/apps/acc10000000000000001--"+fixtureApplication, 1)
			if err := zotRegistry.pushImage(t.Context(), foreign+"@"+digest, digest, source); err == nil {
				t.Fatal("Zot accepted a publication to a different repository")
			}
			if err := zotRegistry.pushImage(t.Context(), writeRef, digest, source); err != nil {
				t.Fatal(err)
			}
			current, err := zotRegistry.readManifest(t.Context(), target.image, digest)
			if err != nil {
				t.Fatal(err)
			}
			inspect := exec.CommandContext(t.Context(), skopeo, "inspect", "--tls-verify=true", "--cert-dir", filepath.Dir(certFile), "--authfile", authFile, "--raw", "docker://"+writeRef)
			inspect.Env = oracle.env
			if raw, err := inspect.Output(); err != nil || "sha256:"+hashBytes(raw) != digest {
				t.Fatalf("Skopeo could not confirm the exact copied manifest: %v", err)
			}
			bundle, err := publisher.signAndVerify(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			oracle.verify(t, target, bundle)
			recovered, err := publisher.signAndVerify(t.Context(), target)
			if err != nil || !bytes.Equal(recovered, bundle) {
				t.Fatalf("native retry did not recover the same verified signature: %v", err)
			}
			subjectRef, err := name.NewDigest(target.image, name.StrictValidation)
			if err != nil {
				t.Fatal(err)
			}
			native, err := zotRegistry.bundleReferrers(t.Context(), subjectRef)
			if err != nil || len(native) != 1 {
				t.Fatalf("expected one native artifact: %v", err)
			}
			legacyBundle := oracle.legacySign(t, target)
			combined, err := zotRegistry.bundleReferrers(t.Context(), subjectRef)
			if err != nil || len(combined) != 2 {
				t.Fatalf("expected independent native and Cosign artifacts: %v", err)
			}
			for _, artifact := range combined {
				if artifact.Digest != native[0].Digest {
					if _, err := zotRegistry.readVerifiedBundle(t.Context(), target, current.Descriptor, artifact.Digest.String(), publisher.key); err != nil {
						t.Fatalf("could not read and verify the specific old Cosign artifact: %v", err)
					}
				}
			}
			if err := publisher.verifyPublished(t.Context(), target, legacyBundle); err != nil {
				t.Fatalf("existing Cosign receipt did not survive native readback: %v", err)
			}

		})
	}
}

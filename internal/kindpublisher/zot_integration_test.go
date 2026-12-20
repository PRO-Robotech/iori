// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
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
		name := "carrier"
		sa, audience, repositoryName := "application-publisher", carrierAudience, "iori/system/"+carrierName
		if annotation != "" {
			name = "app"
			sa, audience = fixtureAccount+"--"+fixtureApplication, applicationAudience
			repositoryName = "iori/apps/" + sa
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			token := issuer.token(t, sa, audience)
			auth := authn.FromConfig(authn.AuthConfig{Username: "zot", Password: token})
			zotRegistry, closeZot := openPublisherRegistry(addr, zotTokenService, trust, auth)
			defer closeZot()
			tools := tooling{dir: dir, cosign: cosign, zot: zotRegistry, env: []string{
				"HOME=" + dir, "TMPDIR=" + dir, "TUF_ROOT=" + dir, "PATH=/usr/bin:/bin", "SSL_CERT_FILE=" + certFile, "SSL_CERT_DIR=" + filepath.Dir(certFile), "DOCKER_CONFIG=" + dir,
			}}
			authFile := tools.path("config.json")
			basic := base64.StdEncoding.EncodeToString([]byte("zot:" + token))
			raw := fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, addr, basic)
			if err := os.WriteFile(authFile, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key, err := x509.MarshalPKCS8PrivateKey(signer)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			pub, err := x509.MarshalPKIXPublicKey(&signer.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			tools.publicKey = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
			for path, raw := range map[string][]byte{"publisher.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), "publisher.pub": tools.publicKey, "signing.json": []byte(signingConfig), "trusted.json": []byte(trustedRoot)} {
				if err := os.WriteFile(tools.path(path), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			repository := addr + "/" + repositoryName
			target := subject{digest: digest, image: repository + "@" + digest, referenceAnnotation: annotation}
			writeRef := target.image
			if annotation == "" {
				writeRef = repository + ":carrier-" + strings.TrimPrefix(digest, "sha256:")
			}
			foreign := strings.Replace(repository, repositoryName, "iori/apps/acc10000000000000001--"+fixtureApplication, 1)
			if err := tools.zot.pushImage(t.Context(), foreign+"@"+digest, digest, source); err == nil {
				t.Fatal("Zot accepted a publication to a different repository")
			}
			if err := tools.zot.pushImage(t.Context(), writeRef, digest, source); err != nil {
				t.Fatal(err)
			}
			if err := tools.verifyZotManifest(t.Context(), target.image, digest); err != nil {
				t.Fatal(err)
			}
			inspect := exec.CommandContext(t.Context(), skopeo, "inspect", "--tls-verify=true", "--cert-dir", filepath.Dir(certFile), "--authfile", authFile, "--raw", "docker://"+writeRef)
			inspect.Env = tools.env
			if raw, err := inspect.Output(); err != nil || "sha256:"+hashBytes(raw) != digest {
				t.Fatalf("Skopeo could not confirm the exact copied manifest: %v", err)
			}
			bundle, err := tools.signAndVerify(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			if !matchesBundle(bundle, target) {
				t.Fatal("invalid retained signature")
			}
			if annotation != "" {
				target.image = fmt.Sprintf("%s/iori/other@%s", addr, digest)
				if matchesBundle(bundle, target) {
					t.Fatal("application signature accepted for a different target")
				}
			}
			f, err := os.Open(tools.path("signature.json"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := io.ReadAll(io.LimitReader(f, maxBundle+1))
			if err != nil || !bytes.Equal(got, bundle) {
				t.Fatal("signature did not round-trip")
			}
		})
	}
}

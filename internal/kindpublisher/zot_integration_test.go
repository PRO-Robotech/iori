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
)

// Exercise the pinned OCI clients against a disposable loopback Zot. This
// checks their actual wire formats. Pod identity and repository ACLs are
// separate acceptance checks on the installed cluster.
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
	config, _ := json.Marshal(map[string]any{
		"distSpecVersion": "1.1.1",
		"storage":         map[string]any{"rootDirectory": filepath.Join(root, "storage")},
		"http":            map[string]any{"address": "127.0.0.1", "port": port, "tls": map[string]string{"cert": certFile, "key": keyFile}},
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
		res, err := client.Get("https://" + addr + "/v2/")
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
	policy, _ := json.Marshal(map[string]any{"default": []any{map[string]string{"type": "reject"}}, "transports": map[string]any{"oci": map[string]any{layout: []any{map[string]string{"type": "insecureAcceptAnything"}}}}})
	index, err := os.ReadFile(filepath.Join(layout, "index.json"))
	var single struct{ Manifests []struct{ Digest string } }
	if err != nil || json.Unmarshal(index, &single) != nil || len(single.Manifests) != 1 {
		t.Fatal("expected one OCI descriptor")
	}
	digest := single.Manifests[0].Digest
	for _, annotation := range []string{"", applicationAnnotation} {
		name := "carrier"
		if annotation != "" {
			name = "app"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tools := tooling{dir: dir, cosign: cosign, skopeo: skopeo, env: []string{
				"HOME=" + dir, "TMPDIR=" + dir, "TUF_ROOT=" + dir, "PATH=/usr/bin:/bin", "SSL_CERT_FILE=" + certFile, "SSL_CERT_DIR=" + filepath.Dir(certFile), "DOCKER_CONFIG=" + dir,
			}}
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
			image := addr + "/iori/" + name
			seed := exec.CommandContext(t.Context(), skopeo, "--policy", write(name+".json", policy), "copy", "--dest-cert-dir", filepath.Dir(certFile), "--preserve-digests", "oci:"+layout, "docker://"+image+":fixture")
			seed.Env = tools.env
			if output, err := seed.CombinedOutput(); err != nil {
				t.Fatalf("seed loopback Zot: %s", output)
			}
			target := subject{digest: digest, image: image + "@" + digest, referenceAnnotation: annotation}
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

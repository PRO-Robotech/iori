// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestPinnedZotReleaseRegistry(t *testing.T) {
	zot := os.Getenv("IORI_TEST_ZOT_2_1_24")
	if zot == "" {
		t.Skip("requires the local Zot v2.1.24 binary")
	}
	if !filepath.IsAbs(zot) {
		t.Fatal("Zot binary path must be absolute")
	}

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	serverCA := releaseRegistryCertificate(t, "test server CA", x509.ExtKeyUsageServerAuth, nil)
	publisherCA := releaseRegistryCertificate(t, "test publisher CA", x509.ExtKeyUsageClientAuth, nil)
	foreignCA := releaseRegistryCertificate(t, "test foreign CA", x509.ExtKeyUsageClientAuth, nil)
	server := releaseRegistryCertificate(t, "zot", x509.ExtKeyUsageServerAuth, &serverCA)
	publisher := releaseRegistryCertificate(t, "iori-build", x509.ExtKeyUsageClientAuth, &publisherCA)
	other := releaseRegistryCertificate(t, "other-client", x509.ExtKeyUsageClientAuth, &publisherCA)
	untrusted := releaseRegistryCertificate(t, "iori-build", x509.ExtKeyUsageClientAuth, &foreignCA)

	key, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKey := write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	serverCert := write("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Leaf.Raw}))
	clientCA := write("client-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publisherCA.Leaf.Raw}))

	// Zot takes a configured port. Reserve an ephemeral loopback port until its
	// config has been written, then hand the address to the child process.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	config := write("registry.json", releaseRegistryConfig(t, dir, host, port, serverCert, serverKey, clientCA))
	logPath := filepath.Join(dir, "zot.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	runtime, cancel := context.WithCancel(t.Context())
	defer cancel()
	proc := exec.CommandContext(runtime, zot, "serve", config)
	proc.Dir = dir
	proc.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir}
	proc.Stdout, proc.Stderr = logFile, logFile
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = proc.Wait() }()

	trust := x509.NewCertPool()
	trust.AddCert(serverCA.Leaf)
	client := func(cert *tls.Certificate) *http.Client {
		config := &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12}
		if cert != nil {
			// Send the supplied certificate even if Zot advertises a different
			// CA, so the untrusted certificate exercises TLS rejection.
			config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return cert, nil
			}
		}
		c := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: config},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	anonymousClient, publisherClient := client(nil), client(&publisher)
	otherClient, untrustedClient := client(&other), client(&untrusted)
	endpoint := "https://" + net.JoinHostPort(host, port)
	deadline := time.Now().Add(15 * time.Second)
	for {
		res, err := anonymousClient.Get(endpoint + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := os.ReadFile(logPath)
			t.Fatalf("loopback Zot failed readiness: %v\n%s", err, logs)
		}
		time.Sleep(100 * time.Millisecond)
	}

	const (
		repository = "/v2/iori/release/fixture"
		neighbor   = "/v2/iori-neighbor/release/fixture"
		manifest   = "application/vnd.oci.image.manifest.v1+json"
		image      = `{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`
	)
	imageDigest := "sha256:" + hashBytes([]byte(image))
	upload := "/blobs/uploads/?digest=" + imageDigest
	imageManifest := func(revision string) string {
		return fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[],"annotations":{"org.opencontainers.image.revision":%q}}`,
			manifest, imageDigest, len(image), revision)
	}

	request := func(t *testing.T, c *http.Client, method, path, mediaType, body string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, endpoint+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(path, "/manifests/") {
			req.Header.Set("Accept", manifest)
		}
		if mediaType != "" {
			req.Header.Set("Content-Type", mediaType)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 8192))
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %s, want %d: %s", method, path, res.Status, want, data)
		}
		return string(data)
	}

	tag := "/manifests/fixture"
	first, latest := imageManifest("first"), imageManifest("latest")
	digestPath := "/manifests/sha256:" + hashBytes([]byte(latest))
	request(t, anonymousClient, http.MethodGet, "/v2/", "", "", http.StatusOK)
	request(t, publisherClient, http.MethodPost, repository+upload, "application/octet-stream", image, http.StatusCreated)
	request(t, publisherClient, http.MethodPut, repository+tag, manifest, first, http.StatusCreated)
	request(t, publisherClient, http.MethodPut, repository+tag, manifest, latest, http.StatusCreated)

	t.Run("anonymous pull", func(t *testing.T) {
		if got := request(t, anonymousClient, http.MethodGet, repository+tag, "", "", http.StatusOK); got != latest {
			t.Fatal("anonymous pull did not resolve the updated tag")
		}
		if got := request(t, anonymousClient, http.MethodGet, repository+digestPath, "", "", http.StatusOK); got != latest {
			t.Fatal("anonymous pull returned a different manifest")
		}
		if got := request(t, anonymousClient, http.MethodGet, repository+"/blobs/"+imageDigest, "", "", http.StatusOK); got != image {
			t.Fatal("anonymous pull returned a different blob")
		}
	})

	t.Run("publisher and reader permissions", func(t *testing.T) {
		request(t, anonymousClient, http.MethodPost, repository+upload, "application/octet-stream", image, http.StatusUnauthorized)
		request(t, anonymousClient, http.MethodPut, repository+tag, manifest, first, http.StatusUnauthorized)
		request(t, otherClient, http.MethodGet, repository+digestPath, "", "", http.StatusForbidden)
		request(t, otherClient, http.MethodPost, repository+upload, "application/octet-stream", image, http.StatusForbidden)
		request(t, otherClient, http.MethodPut, repository+tag, manifest, first, http.StatusForbidden)
		request(t, publisherClient, http.MethodDelete, repository+digestPath, "", "", http.StatusForbidden)
	})

	t.Run("deny adjacent repository prefix", func(t *testing.T) {
		request(t, anonymousClient, http.MethodGet, neighbor+digestPath, "", "", http.StatusUnauthorized)
		request(t, publisherClient, http.MethodGet, neighbor+digestPath, "", "", http.StatusForbidden)
		request(t, publisherClient, http.MethodPost, neighbor+upload, "application/octet-stream", image, http.StatusForbidden)
	})

	t.Run("deny publisher name from a foreign CA", func(t *testing.T) {
		res, err := untrustedClient.Get(endpoint + "/v2/")
		if err == nil {
			_ = res.Body.Close()
			t.Fatalf("foreign certificate completed TLS: %s", res.Status)
		}
		if !strings.Contains(err.Error(), "tls:") || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("expected TLS certificate rejection, got %v", err)
		}
	})
}

// Use the shipped Zot policy. Only the bind address, storage directory and
// TLS file paths change for the disposable loopback process.
func releaseRegistryConfig(t *testing.T, dir, host, port, serverCert, serverKey, clientCA string) []byte {
	t.Helper()
	values, err := os.ReadFile("../../deploy/kind-mvp/prerequisites/release-zot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		ConfigFiles map[string]string `yaml:"configFiles"`
	}
	if err := yaml.Unmarshal(values, &profile); err != nil {
		t.Fatal(err)
	}
	var config map[string]json.RawMessage
	if err := json.Unmarshal([]byte(profile.ConfigFiles["config.json"]), &config); err != nil {
		t.Fatal(err)
	}
	var network map[string]json.RawMessage
	if err := json.Unmarshal(config["http"], &network); err != nil {
		t.Fatal(err)
	}
	var storage map[string]any
	if err := json.Unmarshal(config["storage"], &storage); err != nil {
		t.Fatal(err)
	}
	var paths map[string]string
	if err := json.Unmarshal(network["tls"], &paths); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"cert": serverCert, "key": serverKey, "cacert": clientCA} {
		if paths[name] == "" {
			t.Fatalf("release profile is missing TLS %s", name)
		}
		paths[name] = path
	}
	encode := func(value any) json.RawMessage {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	network["address"], network["port"], network["tls"] = encode(host), encode(port), encode(paths)
	storage["rootDirectory"] = filepath.Join(dir, "storage")
	config["http"], config["storage"] = encode(network), encode(storage)
	return encode(config)
}

func releaseRegistryCertificate(t *testing.T, name string, usage x509.ExtKeyUsage, issuer *tls.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  issuer == nil,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	parent, signer := template, key
	if issuer == nil {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		parent, signer = issuer.Leaf, issuer.PrivateKey.(*ecdsa.PrivateKey)
		if usage == x509.ExtKeyUsageServerAuth {
			template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}

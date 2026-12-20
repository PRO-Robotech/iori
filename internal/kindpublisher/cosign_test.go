// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type cosignOracle struct {
	binary, dir string
	env         []string
}

func newCosignOracle(t *testing.T, binary, dir, ca string, key publisherKey) cosignOracle {
	t.Helper()
	private, err := x509.MarshalPKCS8PrivateKey(key.private)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	oracle := cosignOracle{binary: binary, dir: dir, env: []string{
		"HOME=" + dir, "TMPDIR=" + dir, "TUF_ROOT=" + dir, "PATH=/usr/bin:/bin", "DOCKER_CONFIG=" + dir,
		"SSL_CERT_FILE=" + ca, "SSL_CERT_DIR=" + filepath.Dir(ca), "COSIGN_PASSWORD=" + rand.Text(),
	}}
	for name, data := range map[string][]byte{
		"private.key":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		"public.pem":   key.public,
		"signing.json": []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}`),
		"trusted.json": []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if version := oracle.call(t, "version"); !bytes.Contains(version, []byte("v3.1.6")) {
		t.Fatal("expected pinned Cosign v3.1.6")
	}
	return oracle
}

func (o cosignOracle) call(t *testing.T, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), o.binary, args...)
	command.Dir, command.Env = o.dir, o.env
	output, err := command.Output()
	if err != nil {
		t.Fatalf("local Cosign %s failed: %v", args[0], err)
	}
	return output
}

func (o cosignOracle) verify(t *testing.T, expected subject, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(o.dir, "native-bundle.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	options := []string{"--key", "public.pem", "--trusted-root", "trusted.json", "--check-claims=true",
		"--insecure-ignore-tlog=true", "--insecure-ignore-sct=true"}
	result := o.call(t, append([]string{"verify"}, append(options, "--output", "json", expected.image)...)...)
	var signatures []struct {
		Critical struct {
			Type     string `json:"type"`
			Identity struct {
				Ref string `json:"docker-reference"`
			} `json:"identity"`
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
		Optional map[string]string `json:"optional"`
	}
	if err := json.Unmarshal(result, &signatures); err != nil || len(signatures) != 1 {
		t.Fatal("Cosign did not read the exact native OCI signature")
	}
	got := signatures[0]
	if got.Critical.Type != signatureType || got.Critical.Identity.Ref != expected.image || got.Critical.Image.Digest != expected.digest ||
		expected.referenceAnnotation != "" && got.Optional[expected.referenceAnnotation] != expected.image {
		t.Fatal("Cosign returned the wrong signed image")
	}
	offline := append([]string{"verify-blob-attestation"}, options...)
	o.call(t, append(offline, "--bundle", "native-bundle.json", "--digest", strings.TrimPrefix(expected.digest, "sha256:"),
		"--digestAlg", "sha256", "--type", signatureType)...)
}

func (o cosignOracle) legacySign(t *testing.T, expected subject) []byte {
	t.Helper()
	o.call(t, "import-key-pair", "--key", "private.key", "--output-key-prefix", "cosign")
	args := []string{"sign", "--yes", "--key", "cosign.key", "--signing-config", "signing.json",
		"--trusted-root", "trusted.json", "--bundle", "legacy-bundle.json"}
	if expected.referenceAnnotation != "" {
		args = append(args, "--annotations", expected.referenceAnnotation+"="+expected.image)
	}
	o.call(t, append(args, expected.image)...)
	raw, err := os.ReadFile(filepath.Join(o.dir, "legacy-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

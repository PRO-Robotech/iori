// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the unmodified binary with synthetic material and no registry,
// token, TUF refresh, timestamp authority or transparency-log endpoint.
func TestPinnedCosignImportsCertManagerPKCS8(t *testing.T) {
	path := os.Getenv("IORI_TEST_COSIGN_3_1_6")
	if path == "" {
		t.Skip("set IORI_TEST_COSIGN_3_1_6 to the pinned publisher tool")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("expected an absolute Cosign path")
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tools := tooling{dir: dir, cosign: path, publicKey: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}),
		env: []string{"HOME=" + dir, "TMPDIR=" + dir, "PATH=/usr/bin:/bin", "TUF_ROOT=" + dir}}
	for name, data := range map[string][]byte{
		"publisher.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
		"publisher.pub": tools.publicKey, "input": []byte("iori isolated key conversion check"),
		"signing.json": []byte(signingConfig), "trusted.json": []byte(trustedRoot),
	} {
		if err := os.WriteFile(tools.path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := tools.verifyVersion(t.Context()); err != nil {
		t.Fatal(err)
	}
	sign := func(file string) []string {
		return []string{"sign-blob", "--yes", "--signing-config", tools.path("signing.json"), "--trusted-root", tools.path("trusted.json"), "--key", tools.path(file), "--bundle", tools.path("result.sigstore"), tools.path("input")}
	}
	plain := exec.CommandContext(t.Context(), path, sign("publisher.key")...)
	plain.Env = append(tools.env, "COSIGN_PASSWORD=")
	plain.Dir = dir
	var diag bytes.Buffer
	plain.Stderr = &diag
	if plain.Run() == nil || !(bytes.Contains(diag.Bytes(), []byte("PEM")) || bytes.Contains(diag.Bytes(), []byte("pem"))) {
		t.Fatal("expected pinned Cosign to reject the unconverted PKCS#8 PEM")
	}
	converted, err := tools.importSigningKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := converted.command(t.Context(), "sign a test blob", path, 0, sign("cosign.key")...); err != nil {
		t.Fatal(err)
	}
	if _, err := tools.command(t.Context(), "verify the imported identity", path, 0, "verify-blob", "--key", tools.path("publisher.pub"), "--bundle", tools.path("result.sigstore"), "--insecure-ignore-tlog=true", "--insecure-ignore-sct=true", "--trusted-root", tools.path("trusted.json"), tools.path("input")); err != nil {
		t.Fatal(err)
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestOpenBaoNativeFoundation exercises the release daemon on loopback.
// Only the encrypted database is stored in the temporary working directory.
func TestOpenBaoNativeFoundation(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to the pinned Linux amd64 executable")
	}
	file, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	file.Close()
	if err != nil || hex.EncodeToString(hash.Sum(nil)) != "3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8" {
		t.Fatal("OpenBao binary hash mismatch")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	config := filepath.Join(dir, "server.hcl")
	raw := fmt.Sprintf("disable_mlock = true\napi_addr = \"http://%s\"\nstorage \"pebbledb\" {\n path = %q\n}\nlistener \"tcp\" {\n address = \"%s\"\n tls_disable = true\n}\n", addr, filepath.Join(dir, "data"), addr)
	if err := os.WriteFile(config, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	// OpenBao 2.7.3 still probes JWKS when skip_jwks_validation is set.
	// Kaname does not exist at this stage. Reject the two probes locally
	// so the native test cannot depend on the host resolver or a live cluster.
	target, err := url.Parse(platformLoginJWKS)
	if err != nil {
		t.Fatal(err)
	}
	var probes atomic.Int32
	offline := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Host == target.Host {
			probes.Add(1)
		} else {
			t.Error("unexpected outbound request during local OpenBao bootstrap")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer offline.Close()
	server := exec.CommandContext(ctx, binary, "server", "-config="+config)
	server.Dir = dir
	server.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "GOMAXPROCS=2", "HTTPS_PROXY=" + offline.URL}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = server.Wait() }()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	bao := baoClient{"http://" + addr, client}
	for i := 0; i < 80; i++ {
		if _, err = bao.status(ctx); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	var init struct {
		Keys [][]byte `json:"keys_base64"`
		Root string   `json:"root_token"`
	}
	if err := bao.call(ctx, http.MethodPut, "sys/init", "", []byte(`{"secret_shares":5,"secret_threshold":3}`), &init); err != nil {
		t.Fatal(err)
	}
	keys := projectedFiles{}
	defer keys.wipe()
	for i, k := range init.Keys {
		keys[shareName(i)] = k
	}
	if _, err := bao.unseal(ctx, keys); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := bao.call(ctx, http.MethodPost, "auth/token/revoke-self", init.Root, []byte("{}"), nil); err != nil {
			t.Error(err)
		}
	}()
	_, anchors := kindPKIFixture(t)
	plan, err := foundationPlan(anchors["root.crt"])
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.configure(ctx, plan, init.Root); err != nil {
		t.Fatal(err)
	}
	checkOpenBaoFoundationRoleWriter(t, ctx, bao, init.Root)
	anchors, err = bao.prepareKindPKI(ctx, init.Root)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateKindAnchors(anchors, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := bao.provisionApplications(ctx, init.Root, anchors); err != nil {
		t.Fatal(err)
	}
	if got := probes.Load(); got < 2 {
		t.Fatalf("expected both unavailable JWKS probes on loopback, got %d", got)
	}
	checkOpenBaoApplicationBootstrap(t, ctx, bao, init.Root, anchors)
	root, err := kindRoot(anchors["root.crt"], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range kindPKIRoles {
		t.Run(role.name, func(t *testing.T) {
			issuer, err := kindIntermediate(root, anchors[role.authority+".ca.crt"], role.authority, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			csr := &x509.CertificateRequest{Subject: pkix.Name{CommonName: role.commonName}, DNSNames: role.dns}
			if role.ip != "" {
				csr.IPAddresses = []net.IP{net.ParseIP(role.ip)}
			}
			if role.uri != "" {
				u, err := url.Parse(role.uri)
				if err != nil {
					t.Fatal(err)
				}
				csr.URIs = []*url.URL{u}
			}
			var private any = kindPKITestKey(t)
			if role.ed25519 {
				_, k, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				private = k
			} else if role.operatorRSA {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				private = k
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, csr, private)
			if err != nil {
				t.Fatal(err)
			}
			req := map[string]any{
				"common_name": role.commonName, "alt_names": strings.Join(role.dns, ","), "uri_sans": role.uri, "ip_sans": role.ip,
				"ttl": "24h0m0s", "exclude_cn_from_sans": "true",
				"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
			}
			var signed kindPKIResponse[kindPKIIssuerData]
			if err := bao.writeKindPKI(ctx, init.Root, "pki-"+role.authority+"/sign/"+role.name, req, &signed); err != nil {
				t.Fatal(err)
			}
			if verifiedKindLeaf([]byte(signed.Data.Certificate), role, issuer, root, time.Now()) == nil {
				t.Error("incompatible OpenBao certificate")
			}
			if role.namespace == "prt-kyverno" {
				// cert-manager omits the self-signed certificate when assembling
				// tls.crt. Kyverno only accepts a single serving certificate.
				anchor, err := sameKeyAnchor(issuer, signed.Data.IssuingCA, time.Now())
				if err != nil || len(signed.Data.Chain) != 1 || !sameKindPKICert(signed.Data.Chain[0], anchor) {
					t.Fatalf("unexpected Kyverno signing response: chain length %d, issuer check %v", len(signed.Data.Chain), err)
				}
			}
		})
	}
}

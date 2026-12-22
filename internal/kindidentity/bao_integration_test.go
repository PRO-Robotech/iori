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
	"maps"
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
	t.Run("iori-base", func(t *testing.T) { checkNativeFoundation(t, binary, unifiedKindPKIProfile) })
	t.Run("iori-database", func(t *testing.T) { checkNativeFoundation(t, binary, databaseKindPKIProfile) })
	t.Run("full", func(t *testing.T) { checkNativeFoundation(t, binary, fullKindPKIProfile) })
}

func offlineJWKSProxy(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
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
	t.Cleanup(offline.Close)
	return offline.URL, &probes
}

func checkNativeFoundation(t *testing.T, binary string, profile kindPKIProfile) {
	t.Helper()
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
	offline, probes := offlineJWKSProxy(t)
	server := exec.CommandContext(ctx, binary, "server", "-config="+config)
	server.Dir = dir
	server.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "GOMAXPROCS=2", "HTTPS_PROXY=" + offline}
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
	kubernetesCA := anchors["root.crt"]
	nativeJobs := profile == databaseKindPKIProfile
	plan, err := installationFoundationPlan(kubernetesCA, profile, nativeJobs)
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.configure(ctx, plan, init.Root); err != nil {
		t.Fatal(err)
	}
	checkOpenBaoFoundationRoleWriter(t, ctx, bao, init.Root)
	t.Run("Kaname private Agent", func(t *testing.T) {
		checkOpenBaoKanameAgent(t, ctx, bao, init.Root)
	})
	anchors, err = bao.prepareKindPKI(ctx, init.Root, profile, nativeJobs)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateKindAnchors(anchors, time.Now(), profile); err != nil {
		t.Fatal(err)
	}
	if err := bao.provisionApplications(ctx, init.Root, anchors, profile); err != nil {
		t.Fatal(err)
	}
	if err := bao.prepareKindManagedHTTPS(ctx, init.Root, kubernetesCA, anchors, "prt-envoy.svc.cluster.local"); err != nil {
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
	t.Run("managed HTTPS issuer", func(t *testing.T) {
		checkNativeManagedIssuer(t, ctx, bao, init.Root, root)
	})
	for _, role := range profile.installationRoles(nativeJobs) {
		t.Run(role.name, func(t *testing.T) {
			issuer := root
			if role.authority != kindRootAuthority {
				var err error
				issuer, err = kindIntermediate(root, anchors[role.authority+".ca.crt"], role.authority, time.Now())
				if err != nil {
					t.Fatal(err)
				}
			}
			if role.name == cnpgTenantServerRole {
				role.dns = []string{"iori-ffeeddccbbaa998877665544-pg-rw.prt-cnpg.svc"}
			}
			if role.databaseClientSuffix != "" {
				role.commonName = "iori-ffeeddccbbaa998877665544" + role.databaseClientSuffix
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
			// Exercise the same least-privilege signing policy cert-manager gets
			// through Kubernetes auth. The real request must still succeed.
			token := issuerPolicyTestToken(t, ctx, bao, init.Root, role.name)
			if role.authority == kindRootAuthority {
				checkSystemWebhookPolicy(t, ctx, bao, token, role, req)
			}
			checkCNPGReplicationNames(t, ctx, bao, token, role, req)
			if role.name == cnpgTenantServerRole {
				checkCNPGTenantIssuer(t, ctx, bao, token, req)
			}
			if role.databaseClientSuffix != "" {
				checkCNPGMigrationClientIssuer(t, ctx, bao, token, role, req)
			}
			if err := bao.writeKindPKI(ctx, token, "pki-"+role.authority+"/sign/"+role.name, req, &signed); err != nil {
				t.Fatal(err)
			}
			if verifiedKindLeaf([]byte(signed.Data.Certificate), role, issuer, root, time.Now()) == nil {
				t.Error("incompatible OpenBao certificate")
			}
			if role.name == "native-admission" {
				// cert-manager uses the issuing CA and chain to populate its Secret.
				if !sameKindPKICert(signed.Data.IssuingCA, issuer) || !kindPKIChain(signed.Data.Chain, issuer, root) {
					t.Fatal("admission signing response did not include the verified OpenBao CA chain")
				}
			}
			if role.authority == kindRootAuthority {
				if !sameKindPKICert(signed.Data.IssuingCA, root) || len(signed.Data.Chain) != 1 || !sameKindPKICert(signed.Data.Chain[0], root) {
					t.Fatalf("unexpected direct webhook signing response: chain length %d", len(signed.Data.Chain))
				}
			}
		})
	}
}

func issuerPolicyTestToken(t *testing.T, ctx context.Context, bao baoClient, root, name string) string {
	t.Helper()
	var issued struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	body := []byte(fmt.Sprintf(`{"policies":[%q],"no_default_policy":true,"ttl":"1m","type":"batch"}`, "bao-"+name))
	if err := bao.call(ctx, http.MethodPost, "auth/token/create", root, body, &issued); err != nil || issued.Auth.Token == "" {
		t.Fatalf("cannot exercise signing policy %s: %v", name, err)
	}
	return issued.Auth.Token
}

func checkSystemWebhookPolicy(t *testing.T, ctx context.Context, bao baoClient, token string, role kindPKIRole, req map[string]any) {
	t.Helper()
	for _, other := range kindPKIRoles {
		if other.authority != kindRootAuthority || other.name == role.name {
			continue
		}
		foreign := maps.Clone(req)
		foreign["alt_names"] = strings.Join(other.dns, ",")
		for _, name := range []string{role.name, other.name} {
			sign := "pki-root/sign/" + name
			err := bao.writeKindPKI(ctx, token, sign, foreign, nil)
			if err == nil || err.Error() != fmt.Sprintf("OpenBao %s returned HTTP %d", sign, http.StatusForbidden) {
				t.Fatalf("%s did not deny %s DNS names at %s through its ACL: %v", role.name, other.name, sign, err)
			}
		}
	}
}

func checkCNPGReplicationNames(t *testing.T, ctx context.Context, bao baoClient, token string, role kindPKIRole, req map[string]any) {
	t.Helper()
	sign := "pki-" + role.authority + "/sign/" + role.name
	// CNPG's built-in map also accepts the generic CN. Never issue it, or
	// the other cluster's identity, even when the client supplies a valid CSR.
	for _, cn := range []string{"streaming_replica", "kaname-postgres-replication", "iori-postgres-replication"} {
		if cn != "streaming_replica" && cn == role.name {
			continue
		}
		bad := maps.Clone(req)
		bad["common_name"] = cn
		err := bao.writeKindPKI(ctx, token, sign, bad, nil)
		if err == nil || err.Error() != fmt.Sprintf("OpenBao %s returned HTTP %d", sign, http.StatusForbidden) {
			t.Fatalf("%s did not deny replication CN %q through its ACL: %v", role.name, cn, err)
		}
	}
}

func checkCNPGTenantIssuer(t *testing.T, ctx context.Context, bao baoClient, token string, req map[string]any) {
	t.Helper()
	const sign = "pki-iori-postgres/sign/iori-cnpg-tenant-server"
	for _, tc := range []struct{ field, value string }{
		{"alt_names", "iori-postgres-rw.prt-iori.svc"},
		{"alt_names", "unrelated-pg-rw.prt-cnpg.svc"},
		{"alt_names", "*.prt-cnpg.svc"},
		{"common_name", "iori_migrate"},
		{"ip_sans", "127.0.0.1"},
		{"uri_sans", "spiffe://iori-kind.local/owners/iori-controller"},
	} {
		bad := maps.Clone(req)
		bad[tc.field] = tc.value
		if err := bao.writeKindPKI(ctx, token, sign, bad, nil); err == nil {
			t.Fatalf("issuer accepted unexpected %s %q", tc.field, tc.value)
		}
	}
}

func checkCNPGMigrationClientIssuer(t *testing.T, ctx context.Context, bao baoClient, token string, role kindPKIRole, req map[string]any) {
	t.Helper()
	sign := "pki-iori-postgres/sign/" + role.name
	for _, tc := range []struct{ field, value string }{
		{"common_name", "foreign" + role.databaseClientSuffix},
		{"common_name", "iori-ffeeddccbbaa998877665544-pg-rw"},
		{"alt_names", "tenant.prt-cnpg.svc"},
		{"uri_sans", "spiffe://iori-kind.local/owners/iori-controller"},
		{"ip_sans", "127.0.0.1"},
		{"exclude_cn_from_sans", "false"},
	} {
		bad := maps.Clone(req)
		bad[tc.field] = tc.value
		if err := bao.writeKindPKI(ctx, token, sign, bad, nil); err == nil {
			t.Fatalf("migration client issuer accepted unexpected %s %q", tc.field, tc.value)
		}
	}
	for _, other := range cnpgMigrationClientIssuers {
		if other.name != role.name && bao.writeKindPKI(ctx, token, "pki-iori-postgres/sign/"+other.name, req, nil) == nil {
			t.Fatal("migration client issuer token could sign for the other client")
		}
	}
}

func checkOpenBaoKanameAgent(t *testing.T, ctx context.Context, bao baoClient, root string) {
	t.Helper()
	var token struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := bao.call(ctx, http.MethodPost, "auth/token/create", root,
		[]byte(`{"policies":["kaname-signing"],"no_default_policy":true,"ttl":"1m","type":"batch"}`), &token); err != nil {
		t.Fatal(err)
	}
	if token.Auth.ClientToken == "" {
		t.Fatal("OpenBao did not issue the scoped Kaname Agent token")
	}
	call := func(t *testing.T, method, path, body string, out any, status int) {
		t.Helper()
		err := bao.call(ctx, method, "platform-secrets/"+path, token.Auth.ClientToken, []byte(body), out)
		if status == 0 && err == nil {
			return
		}
		if status != 0 && err != nil && strings.HasSuffix(err.Error(), fmt.Sprintf("HTTP %d", status)) {
			return
		}
		t.Fatalf("%s %s: expected status %d (0 for success), got %v", method, path, status, err)
	}
	const (
		seed      = `{"options":{"cas":0},"data":{"wrapped":"fixture"}}`
		marker    = `{"options":{"cas":0},"data":{}}`
		destroyV1 = `{"versions":[1]}`
	)
	t.Run("mail code key", func(t *testing.T) {
		const path = "data/prt-kaname/mail-codes/v1"
		// The private Agent can read one version after the controller wins
		// CAS=0. It cannot create the initial record or change its lifetime.
		call(t, http.MethodPost, path, seed, nil, http.StatusForbidden)
		if err := bao.call(ctx, http.MethodPost, "platform-secrets/"+path, root, []byte(seed), nil); err != nil {
			t.Fatal(err)
		}
		call(t, http.MethodGet, path, "", nil, 0)
		call(t, http.MethodPost, path, `{"options":{"cas":1},"data":{"wrapped":"other"}}`, nil, http.StatusForbidden)
		call(t, http.MethodGet, "data/prt-kaname/mail-codes/v2", "", nil, http.StatusForbidden)
		call(t, http.MethodGet, "metadata/prt-kaname/mail-codes/v1", "", nil, http.StatusForbidden)
		call(t, http.MethodPut, "destroy/prt-kaname/mail-codes/v1", destroyV1, nil, http.StatusForbidden)
	})
	for _, tc := range []struct {
		name, path, payload string
	}{
		{"published generation", "totp/00000000000000000000000000000001", seed},
		{"absent generation", "totp/00000000000000000000000000000002", marker},
		{"published operation key", "operation-keys/iop00000000000000001", seed},
		{"retired operation before publish", "operation-keys/iop00000000000000002", marker},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "prt-kaname/" + tc.path
			data, metadata, destroy := "data/"+path, "metadata/"+path, "destroy/"+path
			call(t, http.MethodGet, metadata, "", nil, http.StatusNotFound)
			call(t, http.MethodPost, data, `{"data":{"wrapped":"fixture"}}`, nil, http.StatusBadRequest)
			call(t, http.MethodPost, data, tc.payload, nil, 0)
			var record struct {
				Data struct {
					Values   map[string]string `json:"data"`
					Metadata struct {
						Version int `json:"version"`
					} `json:"metadata"`
				} `json:"data"`
			}
			call(t, http.MethodGet, data, "", &record, 0)
			if record.Data.Metadata.Version != 1 ||
				(tc.payload == seed && record.Data.Values["wrapped"] != "fixture") ||
				(tc.payload == marker && len(record.Data.Values) != 0) {
				t.Fatal("KV data did not confirm the created version 1")
			}
			call(t, http.MethodPost, data, `{"options":{"cas":1},"data":{"wrapped":"replacement"}}`, nil, http.StatusForbidden)
			call(t, http.MethodDelete, data, "", nil, http.StatusForbidden)
			call(t, http.MethodDelete, metadata, "", nil, http.StatusForbidden)
			call(t, http.MethodPut, "delete/"+path, destroyV1, nil, http.StatusForbidden)
			call(t, http.MethodPut, destroy, destroyV1, nil, 0)
			var retired struct {
				Data struct {
					CurrentVersion int `json:"current_version"`
					Versions       map[string]struct {
						Destroyed bool `json:"destroyed"`
					} `json:"versions"`
				} `json:"data"`
			}
			call(t, http.MethodGet, metadata, "", &retired, 0)
			if retired.Data.CurrentVersion != 1 || len(retired.Data.Versions) != 1 || !retired.Data.Versions["1"].Destroyed {
				t.Fatal("KV metadata did not confirm destruction of version 1")
			}
			call(t, http.MethodGet, data, "", nil, http.StatusNotFound)
			call(t, http.MethodPost, data, seed, nil, http.StatusForbidden)
		})
	}
	for _, directory := range []string{"totp", "operation-keys"} {
		prefix := "prt-kaname/" + directory + "/"
		nested := prefix + "nested/generation"
		call(t, "LIST", "metadata/"+prefix, "", nil, http.StatusForbidden)
		call(t, http.MethodPost, "data/"+nested, seed, nil, http.StatusForbidden)
		call(t, http.MethodGet, "metadata/"+nested, "", nil, http.StatusForbidden)
		call(t, http.MethodPut, "destroy/"+nested, destroyV1, nil, http.StatusForbidden)
		call(t, http.MethodDelete, "metadata/"+prefix+"not-a-record", "", nil, http.StatusForbidden)
	}
	call(t, http.MethodPut, "destroy/prt-kaname/signing/kaname-fixture", destroyV1, nil, http.StatusForbidden)
	call(t, http.MethodGet, "data/prt-kaname/second-factor-encryption/v2", "", nil, http.StatusForbidden)
}

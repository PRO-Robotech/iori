// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsattempt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOpenBaoNativeMetricsAttempts(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to a local OpenBao 2.7.3 binary")
	}
	bao := newNativeBao(t, binary)
	stop := bao.start(t)
	root, unseal := bao.initialize(t)

	cfg := bao.cfg
	bao.seed(t, root, cfg, "old")
	bao.login(t, cfg, "old")
	stop()
	dataDirectory := filepath.Join(bao.dir, "data")
	snapshot := filepath.Join(bao.dir, "snapshot")
	if err := os.CopyFS(snapshot, os.DirFS(dataDirectory)); err != nil {
		t.Fatal(err)
	}
	stop = bao.start(t)
	unseal()
	a, b := newClient(t, cfg), newClient(t, cfg)
	ctx := t.Context()
	contested, expires := rand.Text(), time.Now().Add(MaxProofLifetime)
	start := make(chan struct{})
	var winners atomic.Int32
	var group sync.WaitGroup
	for i := range 8 {
		consumer := []*Client{a, b}[i%2]
		group.Go(func() {
			<-start
			ok, err := consumer.Consume(ctx, cfg.InstallationID, contested, expires)
			if err != nil {
				t.Errorf("competing consumer: %v", err)
			}
			if ok {
				winners.Add(1)
			}
		})
	}
	close(start)
	group.Wait()
	if winners.Load() != 1 {
		t.Fatalf("shared CAS admitted %d dispatches", winners.Load())
	}

	// Drop the response after a native write committed and then discard the
	// caller. A second replica cannot turn that ambiguous result into a win.
	lostClient := newClient(t, cfg)
	transport := lostClient.http.Transport
	var dropped atomic.Int32
	lostClient.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(req)
		if err == nil && req.Method == http.MethodPost && resp.StatusCode == http.StatusOK {
			dropped.Add(1)
			_ = resp.Body.Close()
			return nil, io.ErrUnexpectedEOF
		}
		return resp, err
	})
	lost, lostExpiry := rand.Text(), time.Now().Add(MaxProofLifetime)
	if ok, err := lostClient.Consume(ctx, cfg.InstallationID, lost, lostExpiry); ok || !errors.Is(err, ErrUnavailable) || dropped.Load() != 1 {
		t.Fatalf("response lost after write = %v, %v (%d writes)", ok, err, dropped.Load())
	}
	if ok, err := b.Consume(ctx, cfg.InstallationID, lost, lostExpiry); ok || err != nil {
		t.Fatalf("replica replay of the lost write = %v, %v", ok, err)
	}
	stop()
	stop = bao.start(t)
	unseal()
	restarted := newClient(t, cfg)
	if !time.Now().Add(clockSkew).Before(lostExpiry) {
		t.Fatal("restarted after the proof expired")
	}
	if ok, err := restarted.Consume(ctx, cfg.InstallationID, lost, lostExpiry); ok || err != nil {
		t.Fatalf("replay after persistent OpenBao restart = %v, %v", ok, err)
	}

	oldID, oldExpiry := rand.Text(), time.Now().Add(7*time.Second)
	if ok, err := restarted.Consume(ctx, cfg.InstallationID, oldID, oldExpiry); !ok || err != nil {
		t.Fatalf("OpenBao did not resume regular admission after restart: %v, %v", ok, err)
	}
	oldToken, err := readAgentToken(cfg.AgentTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	target := strings.TrimPrefix(a.paths[0], bao.cfg.Origin+"/v1/")
	bao.expect(t, http.MethodDelete, target, oldToken, nil, nil, http.StatusForbidden)
	bao.expect(t, http.MethodDelete, strings.Replace(target, "/data/", "/metadata/", 1), oldToken, nil, nil, http.StatusForbidden)
	bao.expect(t, http.MethodGet, "sys/mounts", oldToken, nil, nil, http.StatusForbidden)
	bao.expect(t, http.MethodPost, "auth/token/revoke", root, map[string]string{"token": oldToken}, nil, http.StatusNoContent)
	if ok, err := restarted.Consume(ctx, cfg.InstallationID, rand.Text(), oldExpiry); ok || !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("revoked registry credential = %v, %v", ok, err)
	}

	// An independently fenced generation starts empty after recovery. Even
	// then, the pre-fence proof is too old for its new shard.
	recovered := cfg
	recovered.Generation = uuid.NewString()
	recovered.FenceAt = time.Now().Add(-4 * time.Second)
	recovered.AgentTokenFile = filepath.Join(bao.dir, "recovered-token")
	bao.seed(t, root, recovered, "recovered")
	bao.login(t, recovered, "recovered")
	c := newClient(t, recovered)
	if chrono := time.Now().Add(clockSkew); !chrono.Before(oldExpiry) {
		t.Fatal("recovery fixture exceeded the pre-fence proof's lifetime")
	}
	if ok, err := c.Consume(ctx, cfg.InstallationID, oldID, oldExpiry); ok || err != nil {
		t.Fatalf("pre-fence proof on the empty recovery ledger = %v, %v", ok, err)
	}
	freshID, freshExpiry := rand.Text(), time.Now().Add(MaxProofLifetime)
	if ok, err := c.Consume(ctx, cfg.InstallationID, freshID, freshExpiry); !ok || err != nil {
		t.Fatalf("fresh proof on the recovery ledger = %v, %v", ok, err)
	}
	shard := sha256.Sum256([]byte(freshID))[0] % shardCount
	removed := strings.TrimPrefix(c.paths[shard], bao.cfg.Origin+"/v1/")
	var sameShard string
	for {
		sameShard = rand.Text()
		if sha256.Sum256([]byte(sameShard))[0]%shardCount == shard {
			break
		}
	}
	metadata := strings.Replace(removed, "/data/", "/metadata/", 1)
	changed := ShardMetadata(cfg.InstallationID, recovered.Generation, recovered.FenceAt.Add(time.Nanosecond))
	race := newClient(t, recovered)
	base := race.http.Transport
	var writeStatus int
	race.http.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			// A stale metadata CAS must fail independently of data versions.
			var rejection struct{ Errors []string }
			bao.expect(t, http.MethodPost, metadata, root, map[string]any{
				"metadata_cas": 0, "custom_metadata": changed,
			}, &rejection, http.StatusBadRequest)
			bao.expect(t, http.MethodPost, metadata, root, map[string]any{
				"metadata_cas": 1, "custom_metadata": changed,
			}, nil, http.StatusNoContent)
		}
		resp, err := base.RoundTrip(req)
		if resp != nil && req.Method == http.MethodPost {
			writeStatus = resp.StatusCode
		}
		return resp, err
	})
	if ok, err := race.Consume(ctx, cfg.InstallationID, sameShard, freshExpiry); ok || !errors.Is(err, ErrUnavailable) || writeStatus != http.StatusOK {
		t.Fatalf("metadata changed before successful data CAS acknowledgement = %v, %v (HTTP %d)", ok, err, writeStatus)
	}
	bao.expect(t, http.MethodDelete, metadata, root, nil, nil, http.StatusNoContent)
	newToken, err := readAgentToken(recovered.AgentTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	bao.expect(t, http.MethodPost, removed, newToken, map[string]any{
		"options": map[string]int{"cas": 0}, "data": map[string]any{"entries": map[string]int64{}},
	}, nil, http.StatusForbidden)
	if ok, err := c.Consume(ctx, cfg.InstallationID, sameShard, freshExpiry); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("new attempt on a removed shard = %v, %v", ok, err)
	}

	// Restore persistent storage from before the first dispatch. The old
	// service token is still present there, so only installed profile binding
	// can reject a freshly timed profile for the same restored generation.
	stop()
	if err := os.Rename(dataDirectory, filepath.Join(bao.dir, "post-consumption")); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dataDirectory, os.DirFS(snapshot)); err != nil {
		t.Fatal(err)
	}
	bao.start(t)
	unseal()
	oldShard := sha256.Sum256([]byte(contested))[0] % shardCount
	oldData := strings.TrimPrefix(a.paths[oldShard], bao.cfg.Origin+"/v1/")
	var backup struct {
		Data struct {
			Metadata struct{ Version int }
		}
	}
	bao.expect(t, http.MethodGet, oldData, oldToken, nil, &backup, http.StatusOK)
	if backup.Data.Metadata.Version != 1 {
		t.Fatal("fixture did not restore the version from before consumption")
	}
	changedFence := cfg
	changedFence.FenceAt = cfg.FenceAt.Add(30 * time.Second)
	if ok, err := newClient(t, changedFence).Consume(ctx, cfg.InstallationID, rand.Text(), time.Now().Add(MaxProofLifetime)); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("restored generation reissued with modified fenceAt = %v, %v", ok, err)
	}
}

type nativeBao struct {
	binary, dir, server, ca, cert, key string
	cfg                                Config
	http                               *http.Client
	caCertificate                      *x509.Certificate
	caKey                              nativeTLSKey
}

func newNativeBao(t *testing.T, binary string) nativeBao {
	t.Helper()
	dir := privateFixtureDirectory(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()

	caKey := nativeKey(t)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "metrics fixture"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := writeNativeFile(t, dir, "ca.crt", certPEM(ca))
	root, err = x509.ParseCertificate(ca)
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, serverKey := nativeLeaf(t, root, caKey, true, "")
	clientCertificate, clientKey := nativeLeaf(t, root, caKey, false, "")
	server := writeNativeFile(t, dir, "server.hcl", []byte(fmt.Sprintf(`
disable_mlock = true
log_level = "error"
api_addr = %q
storage "pebbledb" {
  path = %q
}
listener "tcp" {
  address = %q
  tls_cert_file = %q
  tls_key_file = %q
  tls_client_ca_file = %q
  tls_require_and_verify_client_cert = true
  tls_min_version = "tls13"
}
`, "https://"+address, filepath.Join(dir, "data"), address,
		writeNativeFile(t, dir, "server.crt", certPEM(serverCertificate.Raw)), serverKey.write(t, dir, "server.key"), caFile)))
	certFile := writeNativeFile(t, dir, "client.crt", certPEM(clientCertificate.Raw))
	keyFile := clientKey.write(t, dir, "client.key")
	client, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM(ca)) {
		t.Fatal("fixture CA unavailable")
	}
	load := func() (*tls.Config, error) {
		return &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{client}}, nil
	}
	cfg := Config{InstallationID: "fixture-installation", Generation: uuid.NewString(), Origin: "https://" + address,
		FenceAt: time.Now().Add(-time.Minute), AgentTokenFile: filepath.Join(dir, "attempt-token"), LoadTLS: load,
		ServerSPKISHA256: sha256.Sum256(serverCertificate.RawSubjectPublicKeyInfo)}
	httpClient, err := newOpenBaoClient(load, cfg.ServerSPKISHA256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(httpClient.CloseIdleConnections)
	return nativeBao{binary: binary, dir: dir, server: server, ca: caFile, cert: certFile, key: keyFile,
		cfg: cfg, http: httpClient, caCertificate: root, caKey: caKey}
}

func (b nativeBao) start(t *testing.T) func() {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), b.binary, "server", "-config="+b.server)
	cmd.Dir, cmd.Env = b.dir, []string{"GOMAXPROCS=2", "PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	t.Cleanup(stop)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		var health struct{ Version string }
		if _, err := b.request(t, http.MethodGet, "sys/health", "", nil, &health); err == nil && health.Version != "" {
			if health.Version != "2.7.3" {
				t.Fatalf("unexpected OpenBao test version %s", health.Version)
			}
			return stop
		}
	}
	t.Fatal("native OpenBao did not start")
	return nil
}

func (b nativeBao) waitForKV(t *testing.T, root string) {
	t.Helper()
	const upgrading = "Upgrading from non-versioned to versioned data. This backend will be unavailable for a brief period and will resume service shortly."
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		status, err := b.request(t, http.MethodGet, Mount+"/config", root, nil, nil)
		if err == nil && status == http.StatusOK {
			return
		}
		if status != http.StatusBadRequest || err == nil || err.Error() != upgrading {
			t.Fatalf("read native KV mount: HTTP %d (%v)", status, err)
		}
	}
	t.Fatal("native KV did not finish its version transition")
}

func (b nativeBao) initialize(t *testing.T) (string, func()) {
	t.Helper()
	var init struct {
		Keys []string `json:"keys"`
		Root string   `json:"root_token"`
	}
	b.expect(t, http.MethodPost, "sys/init", "", map[string]int{"secret_shares": 1, "secret_threshold": 1}, &init, http.StatusOK)
	unseal := func() {
		t.Helper()
		var result struct{ Sealed bool }
		b.expect(t, http.MethodPost, "sys/unseal", "", map[string]string{"key": init.Keys[0]}, &result, http.StatusOK)
		if result.Sealed {
			t.Fatal("fixture remains sealed")
		}
	}
	unseal()
	b.expect(t, http.MethodPost, "sys/mounts/"+Mount, init.Root, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil, http.StatusNoContent)
	b.waitForKV(t, init.Root)
	b.expect(t, http.MethodPost, Mount+"/config", init.Root,
		map[string]any{"cas_required": true, "metadata_cas_required": true, "max_versions": 1, "delete_version_after": "0s"}, nil, http.StatusNoContent)
	b.configureAuth(t, init.Root)
	return init.Root, unseal
}

func (b nativeBao) seed(t *testing.T, root string, cfg Config, role string) {
	t.Helper()
	paths, err := ShardPaths(cfg.InstallationID, cfg.Generation)
	if err != nil {
		t.Fatal(err)
	}
	binding := ShardMetadata(cfg.InstallationID, cfg.Generation, cfg.FenceAt)
	for _, path := range paths {
		b.seedShard(t, root, path, binding)
	}
	b.installRole(t, root, paths, role)
}

func (b nativeBao) seedShard(t *testing.T, root, path string, binding map[string]string) {
	t.Helper()
	b.expect(t, http.MethodPost, path, root, map[string]any{
		"options": map[string]int{"cas": 0}, "data": map[string]any{"entries": map[string]int64{}},
	}, nil, http.StatusOK)
	b.bindShard(t, root, path, binding)
}

func (b nativeBao) bindShard(t *testing.T, root, path string, binding map[string]string) {
	t.Helper()
	b.expect(t, http.MethodPost, strings.Replace(path, "/data/", "/metadata/", 1), root, map[string]any{
		"metadata_cas": 0, "custom_metadata": binding,
	}, nil, http.StatusNoContent)
}

func (b nativeBao) installRole(t *testing.T, root string, paths [shardCount]string, role string) {
	t.Helper()
	var policy strings.Builder
	for _, path := range paths {
		fmt.Fprintf(&policy, "path %q { capabilities = [\"read\", \"update\"] }\n", path)
	}
	b.expect(t, http.MethodPost, "sys/policies/acl/"+role, root, map[string]string{"policy": policy.String()}, nil, http.StatusNoContent)
	b.expect(t, http.MethodPost, "auth/metrics-kube/role/"+role, root, map[string]any{
		"bound_service_account_names": []string{"iori-proxy"}, "bound_service_account_namespaces": []string{"fixture"},
		"audience": nativeAudience, "token_policies": []string{role}, "token_no_default_policy": true,
		"token_type": "service", "token_ttl": "2m", "token_max_ttl": "2m",
	}, nil, http.StatusNoContent)
}

const nativeAudience = "openbao://fixture/iori-metrics-attempts"

func (b nativeBao) configureAuth(t *testing.T, root string) {
	t.Helper()
	credential, reviewer := nativeJWT(t, nativeAudience), nativeJWT(t, "kubernetes")
	writeNativeFile(t, b.dir, "kube-token", []byte(credential))
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var review struct {
			Spec struct {
				Token     string
				Audiences []string
			}
		}
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" || r.Method != http.MethodPost ||
			r.Header.Get("Authorization") != "Bearer "+reviewer || json.NewDecoder(r.Body).Decode(&review) != nil ||
			review.Spec.Token != credential || len(review.Spec.Audiences) != 1 || review.Spec.Audiences[0] != nativeAudience {
			t.Error("OpenBao sent an unexpected TokenReview")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
			"status": map[string]any{"authenticated": true, "audiences": review.Spec.Audiences, "user": map[string]string{
				"username": "system:serviceaccount:fixture:iori-proxy", "uid": "555a3daa-561e-424b-9154-95319e00fc2d",
			}},
		})
	}))
	t.Cleanup(kube.Close)
	b.expect(t, http.MethodPost, "sys/auth/metrics-kube", root, map[string]string{"type": "kubernetes"}, nil, http.StatusNoContent)
	b.expect(t, http.MethodPost, "auth/metrics-kube/config", root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(certPEM(kube.Certificate().Raw)), "token_reviewer_jwt": reviewer,
		"disable_local_ca_jwt": true, "disable_iss_validation": true,
	}, nil, http.StatusNoContent)
}

func (b nativeBao) login(t *testing.T, cfg Config, role string) {
	t.Helper()
	path := writeNativeFile(t, b.dir, role+".hcl", []byte(fmt.Sprintf(`
exit_after_auth = true
log_level = "error"
vault {
  address = %q
  ca_cert = %q
  client_cert = %q
  client_key = %q
}
auto_auth {
  method "kubernetes" {
    mount_path = "auth/metrics-kube"
    config = { role = %q, token_path = %q }
  }
  sink "file" {
    config = { path = %q, mode = 384 }
  }
}
`, b.cfg.Origin, b.ca, b.cert, b.key, role, filepath.Join(b.dir, "kube-token"), cfg.AgentTokenFile)))
	cmd := exec.CommandContext(t.Context(), b.binary, "agent", "-config="+path)
	cmd.Dir, cmd.Env = b.dir, []string{"GOMAXPROCS=2", "PATH=/usr/bin:/bin"}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(5*time.Second, func() { _ = cmd.Process.Kill() })
	err := cmd.Wait()
	timer.Stop()
	if err != nil {
		t.Fatalf("native Kubernetes Agent login failed: %v\n%s", err, output.String())
	}
	if _, err := readAgentToken(cfg.AgentTokenFile); err != nil {
		t.Fatal("agent did not write an owner-only service token")
	}
}

func (b nativeBao) expect(t *testing.T, method, path, token string, data, dst any, want int) {
	t.Helper()
	if status, err := b.request(t, method, path, token, data, dst); err != nil || status != want {
		t.Fatalf("%s %s: HTTP %d, expected %d (%v)", method, path, status, want, err)
	}
}

func (b nativeBao) request(t *testing.T, method, path, token string, data, dst any) (int, error) {
	t.Helper()
	var body io.Reader
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	r, err := http.NewRequestWithContext(t.Context(), method, b.cfg.Origin+"/v1/"+path, body)
	if err != nil {
		return 0, err
	}
	r.Header.Set("X-Vault-Request", "true")
	if token != "" {
		r.Header.Set("X-Vault-Token", token)
	}
	if data != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(r)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if dst != nil {
		err = json.NewDecoder(resp.Body).Decode(dst)
	} else if resp.StatusCode == http.StatusBadRequest {
		var rejection struct{ Errors []string }
		if err = json.NewDecoder(resp.Body).Decode(&rejection); err == nil {
			err = errors.New(strings.Join(rejection.Errors, ", "))
		}
	}
	return resp.StatusCode, err
}

func writeNativeFile(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

type nativeTLSKey struct{ *ecdsa.PrivateKey }

func nativeKey(t *testing.T) nativeTLSKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return nativeTLSKey{key}
}

func (k nativeTLSKey) write(t *testing.T, dir, name string) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(k.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return writeNativeFile(t, dir, name, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func nativeLeaf(t *testing.T, ca *x509.Certificate, issuer nativeTLSKey, server bool, identity string) (*x509.Certificate, nativeTLSKey) {
	t.Helper()
	key := nativeKey(t)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture proxy"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		leaf.SerialNumber = big.NewInt(3)
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if identity != "" {
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		leaf.SerialNumber.Add(leaf.SerialNumber, big.NewInt(2))
		leaf.URIs = []*url.URL{uri}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return verified, key
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func nativeJWT(t *testing.T, audience string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	body, err := json.Marshal(map[string]any{
		"iss": "https://fixture.kube", "aud": []string{audience}, "sub": "system:serviceaccount:fixture:iori-proxy",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": "fixture", "serviceaccount": map[string]string{
			"name": "iori-proxy", "uid": "555a3daa-561e-424b-9154-95319e00fc2d",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(encoded))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsattempt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/metricsproxy"
	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoNativeMetricsProxyRecovery(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to a local OpenBao 2.7.3 binary")
	}
	bao := newNativeBao(t, binary)
	stop := bao.start(t)
	root, unseal := bao.initialize(t)
	bao.seed(t, root, bao.cfg, "before-restore")
	old := bao.replicaConfigs(t, bao.cfg, "before-restore")
	stop()
	data := filepath.Join(bao.dir, "data")
	snapshot := filepath.Join(bao.dir, "before-dispatch")
	if err := os.CopyFS(snapshot, os.DirFS(data)); err != nil {
		t.Fatal(err)
	}
	stop = bao.start(t)
	unseal()
	proxy := newNativeRecoveryProxy(t, bao)
	a, b := proxy.start(t, old[0]), proxy.start(t, old[1])
	spent := proxy.issue(t, rand.Text())
	proxy.expect(t, "first dispatch", a, spent, http.StatusOK)
	proxy.expect(t, "live peer replay", b, spent, http.StatusForbidden)
	a.Close()
	b.Close()
	stop()

	stop = bao.start(t)
	unseal()
	a, b = proxy.start(t, old[0]), proxy.start(t, old[1])
	proxy.requireLive(t, spent)
	proxy.expect(t, "restart replay on replica A", a, spent, http.StatusForbidden)
	proxy.expect(t, "restart replay on replica B", b, spent, http.StatusForbidden)
	a.Close()
	b.Close()
	stop()

	// The controlled restore starts with both writers stopped. The old
	// tokens survive in the snapshot and must be retired on the restored Bao.
	if err := os.Rename(data, filepath.Join(bao.dir, "after-dispatch")); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(data, os.DirFS(snapshot)); err != nil {
		t.Fatal(err)
	}
	bao.start(t)
	unseal()
	oldPaths, err := ShardPaths(bao.cfg.InstallationID, bao.cfg.Generation)
	if err != nil {
		t.Fatal(err)
	}
	shard := recoveryShard(spent.claims.RequestID)
	var oldTokens [2]string
	for i, cfg := range old {
		oldTokens[i], err = readAgentToken(cfg.AgentTokenFile)
		if err != nil {
			t.Fatal(err)
		}
		if version := bao.dataVersion(t, oldPaths[shard], oldTokens[i]); version != 1 {
			t.Fatalf("snapshot did not restore the pre-dispatch version for replica %d: %d", i, version)
		}
	}
	if oldTokens[0] == oldTokens[1] {
		t.Fatal("the writers did not have independent credentials")
	}
	bao.expect(t, http.MethodDelete, "auth/metrics-kube/role/before-restore", root, nil, nil, http.StatusNoContent)
	bao.expect(t, http.MethodDelete, "sys/policies/acl/before-restore", root, nil, nil, http.StatusNoContent)
	for _, token := range oldTokens {
		bao.expect(t, http.MethodPost, "auth/token/revoke", root, map[string]string{"token": token}, nil, http.StatusNoContent)
		bao.expect(t, http.MethodGet, oldPaths[shard], token, nil, nil, http.StatusForbidden)
	}

	next := bao.cfg
	next.Generation = uuid.NewString()
	next.FenceAt = time.Now()
	paths, err := ShardPaths(next.InstallationID, next.Generation)
	if err != nil {
		t.Fatal(err)
	}
	binding := ShardMetadata(next.InstallationID, next.Generation, next.FenceAt)
	for i, path := range paths {
		if i != shard {
			bao.seedShard(t, root, path, binding)
		}
	}
	// A credential is already usable elsewhere in this generation. Even in
	// this incomplete installation neither replica can create or use the
	// shard whose replay history has not been established.
	bao.installRole(t, root, paths, "after-restore")
	recovered := bao.replicaConfigs(t, next, "after-restore")
	a, b = proxy.start(t, recovered[0]), proxy.start(t, recovered[1])
	time.Sleep(time.Until(next.FenceAt.Add(2*clockSkew + time.Millisecond)))
	waiting := proxy.issue(t, recoveryRequestInShard(shard))
	if !waiting.claims.ExpiresAt().After(next.FenceAt.Add(MaxProofLifetime + 2*clockSkew)) {
		t.Fatal("fresh proof did not clear the recovery cutoff")
	}
	proxy.expect(t, "missing shard on replica A", a, waiting, http.StatusServiceUnavailable)
	proxy.expect(t, "missing shard on replica B", b, waiting, http.StatusServiceUnavailable)
	bao.expect(t, http.MethodGet, paths[shard], root, nil, nil, http.StatusNotFound)
	bao.expect(t, http.MethodPost, paths[shard], root, map[string]any{
		"options": map[string]int{"cas": 0}, "data": map[string]any{"entries": map[string]int64{}},
	}, nil, http.StatusOK)
	proxy.expect(t, "unbound shard on replica A", a, waiting, http.StatusServiceUnavailable)
	proxy.expect(t, "unbound shard on replica B", b, waiting, http.StatusServiceUnavailable)
	if version := bao.dataVersion(t, paths[shard], root); version != 1 {
		t.Fatalf("Proxy advanced a shard before binding: version %d", version)
	}
	bao.bindShard(t, root, paths[shard], binding)

	proxy.requireLive(t, spent)
	proxy.expect(t, "restored proof on replica A", a, spent, http.StatusForbidden)
	proxy.expect(t, "restored proof on replica B", b, spent, http.StatusForbidden)
	fresh := proxy.issue(t, recoveryRequestInShard(shard))
	proxy.expect(t, "new proof on restarted old replica A", proxy.start(t, old[0]), fresh, http.StatusServiceUnavailable)
	proxy.expect(t, "new proof on restarted old replica B", proxy.start(t, old[1]), fresh, http.StatusServiceUnavailable)
	proxy.expect(t, "new generation dispatch", b, fresh, http.StatusOK)
	proxy.expect(t, "new generation peer replay", a, fresh, http.StatusForbidden)
	if reads := proxy.reads.Load(); reads != 2 {
		t.Fatalf("backend reads = %d, want one in each generation", reads)
	}
}

func (b nativeBao) replicaConfigs(t *testing.T, cfg Config, role string) [2]Config {
	t.Helper()
	replicas := [2]Config{cfg, cfg}
	for i := range replicas {
		replicas[i].AgentTokenFile = filepath.Join(b.dir, fmt.Sprintf("%s-%d-token", role, i))
		b.login(t, replicas[i], role)
	}
	return replicas
}

func (b nativeBao) dataVersion(t *testing.T, path, token string) int {
	t.Helper()
	var reply struct {
		Data struct{ Metadata struct{ Version int } }
	}
	b.expect(t, http.MethodGet, path, token, nil, &reply, http.StatusOK)
	return reply.Data.Metadata.Version
}

func recoveryShard(id string) int {
	return int(sha256.Sum256([]byte(id))[0] % shardCount)
}

func recoveryRequestInShard(shard int) string {
	for {
		id := rand.Text()
		if recoveryShard(id) == shard {
			return id
		}
	}
}

type nativeRecoveryProxy struct {
	trust   metricsgrant.Trust
	scope   metricsproxy.Scope
	query   appmetrics.Query
	signing ed25519.PrivateKey
	inbound *tls.Config
	client  *http.Client
	reads   atomic.Int32
}

func newNativeRecoveryProxy(t *testing.T, bao nativeBao) *nativeRecoveryProxy {
	t.Helper()
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(server bool, uri string) tls.Certificate {
		leaf, key := nativeLeaf(t, bao.caCertificate, bao.caKey, server, uri)
		return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	}
	roots := x509.NewCertPool()
	roots.AddCert(bao.caCertificate)
	serving := identity(true, metricsgrant.ProxyIdentity)
	inbound, err := metricsgrant.ServerTLS(metricsgrant.APICaller, func() (tls.Certificate, *x509.CertPool, error) {
		return serving, roots, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{identity(false, metricsgrant.APICaller)},
	}}, Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	now := time.Now()
	q := appmetrics.Query{Metric: appmetrics.HTTP5xxRate, Start: now.Unix() - 210, End: now.Unix() - 30, Step: 30}
	target := metricsgrant.Target{AccountID: "fixture-account", ProjectID: "fixture-project", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000002", Version: strings.Repeat("a", 64)}
	return &nativeRecoveryProxy{
		trust: metricsgrant.Trust{InstallationID: bao.cfg.InstallationID, ClusterID: "fixture-cluster", Origin: "https://iori.example.test"},
		query: q, signing: signing, inbound: inbound, client: client,
		scope: metricsproxy.Scope{Target: target, Tenant: contract.Tenant{AccountID: 17, ProjectID: 42},
			Windows: []appmetrics.RouteWindow{{Digest: strings.Repeat("b", 64), Start: q.Start, End: q.End}},
			Covered: []metricsproxy.Interval{{Start: q.Start, End: q.End}}, ValidUntil: now.Add(time.Minute)},
	}
}

func (p *nativeRecoveryProxy) start(t *testing.T, cfg Config) *httptest.Server {
	t.Helper()
	key := p.signing.Public().(ed25519.PublicKey)
	handler, err := metricsproxy.NewHandler(metricsproxy.Config{
		Trust: p.trust, Concurrency: 1, PublicKey: func() (ed25519.PublicKey, error) { return key, nil },
		Resolve:  func(_ context.Context, _ string, _ appmetrics.Query) (metricsproxy.Scope, error) { return p.scope, nil },
		Attempts: newClient(t, cfg), Reader: p,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = p.inbound.Clone()
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func (p *nativeRecoveryProxy) ReadBound(_ context.Context, _ store.Address, q appmetrics.Query, _ contract.Tenant, _ []appmetrics.RouteWindow) ([]appmetrics.Sample, error) {
	p.reads.Add(1)
	return []appmetrics.Sample{{Timestamp: q.Start + q.Step, Value: 1}}, nil
}

type nativeRecoveryProof struct {
	value  string
	claims metricsgrant.Claims
}

func (p *nativeRecoveryProxy) issue(t *testing.T, requestID string) nativeRecoveryProof {
	t.Helper()
	now := time.Now().Truncate(time.Millisecond)
	claims := metricsgrant.Claims{
		Origin: p.trust.Origin, Audience: metricsgrant.Audience, RequestID: requestID, InstallationID: p.trust.InstallationID,
		ClusterID: p.trust.ClusterID, Subject: "user:fixture", ClientID: "fixture-client", Level: 1,
		Method: http.MethodGet, Path: "/iori/v1/environments/" + p.scope.Target.EnvironmentID + "/metrics", Action: metricsgrant.Action,
		Target: p.scope.Target, Query: p.query, QueryDigest: strings.Repeat("c", 64),
		IssuedMS: now.UnixMilli(), ExpiresMS: now.Add(metricsgrant.Lifetime).UnixMilli(),
	}
	proof, err := jwsv1.Sign(p.signing, metricsgrant.Type, metricsgrant.KeyID(p.signing.Public().(ed25519.PublicKey)), claims)
	if err != nil {
		t.Fatal(err)
	}
	return nativeRecoveryProof{value: proof, claims: claims}
}

func (p *nativeRecoveryProxy) requireLive(t *testing.T, proof nativeRecoveryProof) {
	t.Helper()
	now := time.Now()
	_, ok := metricsgrant.Verify(proof.value, p.trust, p.signing.Public().(ed25519.PublicKey), now)
	if !ok || !now.Add(clockSkew).Before(proof.claims.ExpiresAt()) {
		t.Fatal("replay check needs a proof still within the normal admission window")
	}
}

func (p *nativeRecoveryProxy) expect(t *testing.T, phase string, server *httptest.Server, proof nativeRecoveryProof, status int) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"proof": proof.value})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+metricsproxy.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatalf("%s: Proxy request failed: %v", phase, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: HTTP %d, wanted %d (read error %v)", phase, resp.StatusCode, status, err)
	}
	if status != http.StatusOK {
		if len(raw) != 0 {
			t.Fatalf("%s: Proxy returned %d bytes without admission", phase, len(raw))
		}
		return
	}
	var result struct {
		RequestID string `json:"request_id"`
		Samples   []appmetrics.Sample
	}
	sample := appmetrics.Sample{Timestamp: p.query.Start + p.query.Step, Value: 1}
	if err := json.Unmarshal(raw, &result); err != nil || result.RequestID != proof.claims.RequestID || !slices.Equal(result.Samples, []appmetrics.Sample{sample}) {
		t.Fatalf("%s: reply did not contain the admitted proof's sample", phase)
	}
}

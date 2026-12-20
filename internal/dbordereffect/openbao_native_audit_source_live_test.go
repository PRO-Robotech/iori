//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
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

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoNativeAuditSourceLive(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		binary = os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	}
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to the disposable OpenBao 2.7.3 binary")
	}
	const (
		device = "iori-audit"
		mount  = "iori-bindings"
		prefix = mount + "/data/account/owner"
	)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir := openBaoNativeAuditTestDirectory(t)
	file, config := filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "audit.hcl")
	const auditConfig = `audit "file" %q {
  options {
    file_path = %q
    mode = "0600"
    log_raw = "false"
    hmac_accessor = "true"
  }
}
`
	if err := os.WriteFile(config, fmt.Appendf(nil, auditConfig, device, file), 0600); err != nil {
		t.Fatal(err)
	}
	addr, root, client := startOpenBaoNativeAuditFixture(t, ctx, binary, dir, config)

	call := func(method, path, token, correlation string, body any, want int) map[string]any {
		t.Helper()
		status, result, err := callOpenBaoNativeAuditFixture(ctx, client, addr, method, path, token, correlation, body)
		if err != nil || status != want {
			t.Fatalf("isolated OpenBao %s %s returned HTTP %d, want %d (%v)", method, path, status, want, err)
		}
		return result
	}
	admin := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		return call(method, path, root, "", body, want)
	}
	admin("POST", OpenBaoEffectAuditHeaderPath(), map[string]bool{"hmac": true}, 204)
	admin("POST", "sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, 204)
	mounts := admin("GET", "sys/mounts", nil, 200)
	accessor, _ := openBaoNativeAuditTestObject(openBaoNativeAuditTestObject(mounts["data"])[mount+"/"])["accessor"].(string)
	vault := vaultkv.Endpoint{Origin: addr, KVMount: mount, AuthMode: vaultkv.AuthProtectedOAuth}
	audit := OpenBaoAuditSource{Vault: vault, DeviceID: device, DeviceEpoch: uuid.NewString(), NamespaceID: "root", MountAccessor: accessor}
	binding := dborderowner.Binding{SourceID: "db-" + strings.Repeat("a", 64), LogicalVersion: "initial"}
	binding.Reference = workloaddelivery.Reference{Path: prefix + "/" + binding.SourceID, Version: "1"}
	policy := fmt.Sprintf("path %q { capabilities = [\"create\"] }", binding.Reference.Path)
	admin("POST", "sys/policies/acl/iori-write", map[string]string{"policy": policy}, 204)
	auth := openBaoNativeAuditTestObject(admin("POST", "auth/token/create", map[string]any{
		"policies": []string{"iori-write"}, "no_default_policy": true, "num_uses": 1, "ttl": "30s",
	}, 200)["auth"])
	token, _ := auth["client_token"].(string)
	tokenAccessor, _ := auth["accessor"].(string)
	if token == "" || tokenAccessor == "" {
		t.Fatal("isolated OpenBao omitted one-use token details")
	}
	hash := func(value string) string {
		reply := admin("POST", "sys/audit-hash/"+device, map[string]string{"input": value}, 200)
		result, _ := openBaoNativeAuditTestObject(reply["data"])["hash"].(string)
		if !auditHMAC(result) {
			t.Fatal("isolated OpenBao omitted the native HMAC")
		}
		return result
	}
	correlation := uuid.NewString()
	query := OpenBaoBindingAuditQuery{
		Source: audit, Target: OpenBaoBindingTarget{Vault: vault, Binding: binding}, BrokerRequestID: correlation,
		AccessorHash: hash(tokenAccessor), CorrelationHash: hash(correlation),
	}
	s, err := NewOpenBaoNativeAuditSource(OpenBaoNativeAuditSourceConfig{Source: audit, Path: file, VaultPathPrefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	assertOpenBaoNativeAuditUnavailable(t, s, query)
	projection, err := openOpenBaoNativeAuditProjection(OpenBaoAuditProjectionPolicy{InstallationID: "test-installation",
		Vault: vault, DeviceID: device, DeviceEpoch: audit.DeviceEpoch, VaultPathPrefix: prefix}, func() (*os.File, error) {
		return openOpenBaoNativeAuditFile(file)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = projection.Close() })
	coveredFrom, observedBefore, err := projection.ConfirmCoverage(ctx)
	if err != nil || coveredFrom.IsZero() || observedBefore.Before(coveredFrom) {
		t.Fatalf("native journal did not confirm coverage before the write: %v", err)
	}
	const ca, dsn = "disposable CA value", "disposable DSN value"
	body := map[string]any{"options": map[string]int{"cas": 0}, "data": map[string]string{"ca": ca, "dsn": dsn}}
	consumed := time.Now().UTC().Truncate(time.Microsecond)
	result := call("POST", binding.Reference.Path, token, correlation, body, 200)
	coveredAfter, observedAfter, err := projection.ConfirmCoverage(ctx)
	if err != nil || coveredAfter != coveredFrom || !observedAfter.After(observedBefore) {
		t.Fatalf("native append did not preserve the coverage lifetime: %v", err)
	}
	batch, err := s.ReadAudit(ctx, query)
	if err != nil || !batch.Complete || len(batch.Records) != 2 {
		t.Fatalf("OpenBao 2.7.3 native CAS0 audit pair unavailable: %v", err)
	}
	for _, record := range batch.Records {
		event := jsonObject(record)
		if openBaoNativeAuditTestObject(event["request"])["id"] != result["request_id"] {
			t.Fatal("reader selected a different native request ID")
		}
		for _, private := range []string{token, tokenAccessor, correlation, ca, dsn} {
			if bytes.Contains(record, []byte(private)) {
				t.Fatal("raw credential, selector, or payload escaped the audit source")
			}
		}
	}
	reader := "iori-db-current-values-" + strings.Repeat("1", 32)
	readerUID := uuid.NewString()
	admin("POST", "sys/policies/acl/"+reader, map[string]string{"policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", binding.Reference.Path)}, 204)
	readAuth := openBaoNativeAuditTestObject(admin("POST", "auth/token/create", map[string]any{
		"policies": []string{reader}, "no_default_policy": true, "num_uses": 1, "ttl": "30s",
		"meta": map[string]string{"role": reader, "service_account_uid": readerUID,
			"service_account_name": "iori-proxy", "service_account_namespace": "prt-iori"},
	}, 200)["auth"])
	readToken, _ := readAuth["client_token"].(string)
	if readToken == "" {
		t.Fatal("OpenBao omitted the disposable reader token")
	}
	began := time.Now().UTC()
	read := call("GET", binding.Reference.Path+"?version=1", readToken, "", nil, 200)
	received := time.Now().UTC()
	readID, _ := read["request_id"].(string)
	readMetadata := openBaoNativeAuditTestObject(openBaoNativeAuditTestObject(read["data"])["metadata"])
	selector := OpenBaoCurrentAuditQuery{Source: audit, Target: query.Target, ReaderRole: reader,
		Read: OpenBaoCurrentAuditRead{RequestID: readID, ReaderUID: readerUID, DeviceEpoch: audit.DeviceEpoch, BeganAt: began, ReceivedAt: received}}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	facts, ok := selectOpenBaoCurrentAudit(ctx, raw, selector, time.Millisecond, 0)
	if !ok || !facts.CreatedAt.Equal(auditTime(readMetadata["created_time"])) || facts.CreatedTimeHash != "" ||
		facts.CAHash != hash(ca) || facts.DSNHash != hash(dsn) {
		t.Fatal("OpenBao 2.7.3 did not project the exact audit evidence for its native read")
	}
	for _, private := range []string{readToken, ca, dsn} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatal("native audit journal contained raw binding material")
		}
	}
	foreign := selector
	foreign.Read.ReaderUID = uuid.NewString()
	if _, ok := selectOpenBaoCurrentAudit(ctx, raw, foreign, time.Millisecond, 0); ok {
		t.Fatal("read evidence escaped the exact reader")
	}
	foreign = selector
	foreign.Target.Binding.Reference.Path += "-foreign"
	if _, ok := selectOpenBaoCurrentAudit(ctx, raw, foreign, time.Millisecond, 0); ok {
		t.Fatal("read evidence escaped the exact binding")
	}
	observer, order := openBaoNativeAuditLiveObserver(t, s, query, consumed, func(readQuery OpenBaoBindingReadQuery) OpenBaoBindingRead {
		version := openBaoNativeAuditTestObject(admin("GET", binding.Reference.Path+"?version=1", nil, 200)["data"])
		metadata := openBaoNativeAuditTestObject(version["metadata"])
		value := openBaoNativeAuditTestObject(version["data"])
		state := openBaoNativeAuditTestObject(admin("GET", strings.Replace(binding.Reference.Path, "/data/", "/metadata/", 1), nil, 200)["data"])
		created, _ := metadata["created_time"].(string)
		if created == "" || value["ca"] != ca || value["dsn"] != dsn || metadata["deletion_time"] != "" ||
			metadata["destroyed"] != false || metadata["version"] != float64(1) || state["current_version"] != float64(1) {
			t.Fatal("independent OpenBao read-back did not confirm the synthetic binding")
		}
		return OpenBaoBindingRead{Query: readQuery, Version: "1", CurrentVersion: "1", CredentialsVerified: true,
			CreatedTimeHash: facts.CreatedTimeHash, CAHash: facts.CAHash, DSNHash: facts.DSNHash,
			NativeAuditReadID: readID, CreatedAt: auditTime(created), MeasuredAt: time.Now()}
	})
	observed, err := observer.ObserveApplied(ctx, order)
	if err != nil || observed.NativeRequestID != result["request_id"] || observed.Outcome.Disposition != dborderowner.EffectApplied {
		t.Fatalf("observer could not correlate native OpenBao 2.7.3 audit with independent KV read-back: %v", err)
	}
	call("POST", binding.Reference.Path, token, correlation, body, 403)
	assertOpenBaoNativeAuditUnavailable(t, s, query)
}

func openBaoNativeAuditLiveObserver(t *testing.T, source *OpenBaoNativeAuditSource, query OpenBaoBindingAuditQuery,
	consumed time.Time, read func(OpenBaoBindingReadQuery) OpenBaoBindingRead,
) (*OpenBaoBindingObserver, dborderowner.EffectOrder) {
	t.Helper()
	f := newBindingObserverFixture(t)
	f.target, f.auditSource = query.Target, query.Source
	f.cfg.Audit, f.cfg.VaultPathPrefix, f.cfg.ReadAudit = query.Source, source.cfg.VaultPathPrefix, source.ReadAudit
	f.cfg.ExpectedBinding = func(key dborderowner.Key) (dborderowner.Binding, error) {
		if key != f.order.Key {
			return dborderowner.Binding{}, dborderowner.ErrDenied
		}
		return query.Target.Binding, nil
	}
	describer := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: f.cfg.Scope, Vault: query.Target.Vault,
		VaultPathPrefix: f.cfg.VaultPathPrefix, Identity: f.cfg.Identity, FingerprintKeyID: f.cfg.FingerprintKeyID,
		ExpectedBinding: f.cfg.ExpectedBinding}}
	descriptor, err := describer.Describe(f.order)
	if err != nil {
		t.Fatal(err)
	}
	f.plan.Operations[0] = descriptor
	digest, err := dborderowner.CanonicalEffectPlanDigest(f.plan)
	if err != nil {
		t.Fatal(err)
	}
	dispatch := &f.record.Dispatch
	dispatch.ConsumedAt, dispatch.RequestID = consumed, query.BrokerRequestID
	permit := &dispatch.Permit
	permit.RequestID, permit.ExpiresAt = dispatch.RequestID, consumed.Add(10*time.Second)
	permit.Intent.TargetDigest, permit.Intent.PlanDigest, permit.Intent.ProviderPlanDigest = descriptor.TargetDigest, descriptor.PlanDigest, digest
	f.issuance.Query = OpenBaoBindingIssuanceQuery{Source: query.Source, Claim: OpenBaoBindingClaim{Target: query.Target,
		Request: dborderowner.EffectRequest{Intent: permit.Intent, RequestID: permit.RequestID}}}
	f.issuance.AccessorHash, f.issuance.CorrelationHash = query.AccessorHash, query.CorrelationHash
	f.issuance.IssuedAt, f.issuance.ExpiresAt = consumed.Add(-time.Second), permit.ExpiresAt
	f.cfg.ReadCurrent = func(_ context.Context, q OpenBaoBindingReadQuery) (OpenBaoBindingRead, error) {
		if q.Source != query.Source || q.Target != query.Target || q.Order != f.order || q.FingerprintKeyID != f.cfg.FingerprintKeyID {
			return OpenBaoBindingRead{}, dborderowner.ErrDenied
		}
		result := read(q)
		result.PayloadDigest = permit.Intent.BindingPayloadDigest
		return result, nil
	}
	observer, err := NewOpenBaoBindingObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return observer, f.order
}

func startOpenBaoNativeAuditFixture(t *testing.T, ctx context.Context, binary, dir, config string) (string, string, *http.Client) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	root := uuid.NewString()
	cmd := exec.CommandContext(ctx, binary, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+dir, "-dev-listen-address="+address, "-config="+config)
	cmd.Env = []string{"BAO_DEV_ROOT_TOKEN_ID=" + root, "GOMAXPROCS=2", "GOMEMLIMIT=128MiB"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	addr := "https://" + address
	for ctx.Err() == nil {
		pem, err := os.ReadFile(filepath.Join(dir, "vault-ca.pem"))
		pool := x509.NewCertPool()
		if err == nil && pool.AppendCertsFromPEM(pem) {
			client := &http.Client{Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
			}, Timeout: time.Second}
			status, health, _ := callOpenBaoNativeAuditFixture(ctx, client, addr, "GET", "sys/health", "", "", nil)
			if status == 200 && health["version"] == "2.7.3" {
				t.Cleanup(client.CloseIdleConnections)
				return addr, root, client
			}
			client.CloseIdleConnections()
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("isolated OpenBao 2.7.3 did not start")
	return "", "", nil
}

func callOpenBaoNativeAuditFixture(ctx context.Context, client *http.Client, addr, method, path, token, correlation string, body any) (int, map[string]any, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, addr+"/v1/"+path, payload)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if correlation != "" {
		req.Header.Set(OpenBaoEffectRequestHeader, correlation)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var result map[string]any
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return resp.StatusCode, result, err
}

func openBaoNativeAuditTestObject(raw any) map[string]any {
	object, _ := raw.(map[string]any)
	return object
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

func TestOpenBaoDatabaseDataReaderNativeOpenBao(t *testing.T) {
	fixture := startNativeDatabaseDataFixture(t)
	cfg, read := databaseDataReaderInputs(t, fixture.origin, fixture.roots)
	cfg.Timeout = 3 * time.Second
	namespace := read.Binding.Vault.Namespace
	parent, child, _ := strings.Cut(namespace, "/")
	namespacePath := "sys/namespaces/" + child
	fixture.admin(http.MethodPost, "", "sys/namespaces/"+parent, map[string]string{})
	fixture.admin(http.MethodPost, parent, namespacePath, map[string]any{
		"custom_metadata": map[string]string{"iori_database_generation": read.Binding.Enrollment.Generation},
	})
	mountPath := "sys/mounts/" + cfg.Vault.KVMount
	fixture.admin(http.MethodPost, namespace, mountPath, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	mount := fixture.admin(http.MethodGet, namespace, mountPath, nil)
	enrolledNamespace := fixture.admin(http.MethodGet, parent, namespacePath, nil)
	read.Binding.Enrollment.NamespaceID, _ = enrolledNamespace["id"].(string)
	read.Binding.Enrollment.MountAccessor, _ = mount["accessor"].(string)
	refreshDatabaseDataFixtureDigest(t, &read)

	dataPath := read.Binding.Reference.Path
	for _, version := range []struct {
		cas int
		dsn string
	}{{0, databaseDataFixtureDSN}, {1, "postgresql://second-version@db.example.test/database"}} {
		written := fixture.admin(http.MethodPost, namespace, dataPath, map[string]any{
			"options": map[string]int{"cas": version.cas},
			"data":    map[string]string{"ca": string(fixture.ca), "dsn": version.dsn},
		})
		if written["version"] != json.Number(fmt.Sprint(version.cas+1)) {
			t.Fatal("native fixture did not create the expected version")
		}
	}

	const (
		policy = "fixture-guard-data-read"
		role   = "fixture-guard-data-reader"
		ttl    = 5 * time.Second
	)
	fixture.admin(http.MethodPost, namespace, "sys/policies/acl/"+policy, map[string]string{
		"policy": fmt.Sprintf("path %q { capabilities = [\"read\"] }", dataPath),
	})
	fixture.admin(http.MethodPost, namespace, "auth/token/roles/"+role, map[string]any{
		"allowed_policies": []string{policy}, "disallowed_policies": []string{"default"}, "orphan": true,
		"renewable": false, "token_type": "service", "token_explicit_max_ttl": int(ttl / time.Second),
		"token_num_uses": 1, "token_no_default_policy": true,
	})

	var issued OpenBaoDatabaseDataCredential
	var calls int
	cfg.Issue = func(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataCredential, error) {
		calls++
		if access.Path != dataPath || access.Version != "1" || access.Vault != read.Binding.Vault ||
			access.Enrollment != read.Binding.Enrollment || access.Selector != read.Selector || access.BindingDigest != read.BindingDigest {
			return OpenBaoDatabaseDataCredential{}, ErrDenied
		}
		ns := fixture.admin(http.MethodGet, parent, namespacePath, nil)
		kv := fixture.admin(http.MethodGet, namespace, mountPath, nil)
		labels, _ := ns["custom_metadata"].(map[string]any)
		observed := databaseidentity.OpenBaoEnrollment{}
		observed.Generation, _ = labels["iori_database_generation"].(string)
		observed.NamespaceID, _ = ns["id"].(string)
		observed.MountAccessor, _ = kv["accessor"].(string)
		if !observed.Valid() || observed != access.Enrollment {
			return OpenBaoDatabaseDataCredential{}, ErrUnavailable
		}
		started := time.Now()
		status, raw := fixture.request(ctx, http.MethodPost, namespace, "auth/token/create/"+role, fixture.root,
			openBaoBindingCreateRequest{Policies: []string{policy}, TTL: ttl.String(), ExplicitMaxTTL: ttl.String(),
				Type: "service", NumUses: 1, NoDefaultPolicy: true})
		defer clear(raw)
		reply := openBaoBindingEnrollmentObject(raw)
		auth, _ := reply["auth"].(map[string]any)
		token, _ := auth["client_token"].(string)
		seconds, _ := auth["lease_duration"].(json.Number)
		lease, leaseErr := seconds.Int64()
		actualTTL := time.Duration(lease) * time.Second
		oneUse := auth["num_uses"] == json.Number("1") && auth["renewable"] == false && auth["orphan"] == true && auth["token_type"] == "service"
		exactPolicy := openBaoBindingExactlyPolicy(auth["policies"], policy) && openBaoBindingExactlyPolicy(auth["token_policies"], policy) &&
			openBaoBindingEmptyArray(auth["identity_policies"])
		if status != http.StatusOK || leaseErr != nil || actualTTL <= 0 || actualTTL > ttl ||
			!oneUse || !exactPolicy || token == "" || token == fixture.root {
			t.Fatalf("native fixture did not issue the expected data token: HTTP %d, auth=%t, token=%t, ttl=%v, one use=%t, exact policy=%t",
				status, auth != nil, token != "", actualTTL, oneUse, exactPolicy)
		}
		issued = OpenBaoDatabaseDataCredential{Access: access, Enrollment: observed, EnrollmentExpiresAt: started.Add(ttl),
			Token: token, ExpiresAt: started.Add(actualTTL)}
		return issued, nil
	}
	reader, err := NewOpenBaoDatabaseDataReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	read.EvidenceExpiresAt = time.Now().Add(3 * time.Second)
	if got, err := reader.Read(t.Context(), read); err != nil || got != databaseDataFixtureDSN || calls != 1 {
		t.Fatal("exact data reader did not return version one using a single native credential", err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), issued.ExpiresAt)
	defer cancel()
	status, raw := fixture.request(ctx, http.MethodGet, namespace, dataPath+"?version=1", issued.Token, nil)
	clear(raw)
	if status != http.StatusForbidden || ctx.Err() != nil {
		t.Fatalf("native token was not spent by its first read: HTTP %d", status)
	}
}

type nativeDatabaseDataFixture struct {
	t            *testing.T
	origin, root string
	ca           []byte
	roots        *x509.CertPool
	client       *http.Client
}

func startNativeDatabaseDataFixture(t *testing.T) *nativeDatabaseDataFixture {
	t.Helper()
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY for isolated OpenBao 2.7.3")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	directory := t.TempDir()
	fixture := &nativeDatabaseDataFixture{t: t, origin: "https://" + address, root: uuid.NewString()}
	server := exec.CommandContext(t.Context(), binary, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+directory, "-dev-listen-address="+address)
	server.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=128MiB", "BAO_DEV_ROOT_TOKEN_ID=" + fixture.root}
	if err := server.Start(); err != nil {
		t.Fatal("could not start isolated OpenBao", err)
	}
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
		ca, err := os.ReadFile(filepath.Join(directory, "vault-ca.pem"))
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			continue
		}
		fixture.ca, fixture.roots = ca, roots
		fixture.client = &http.Client{Timeout: time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		status, raw := fixture.request(t.Context(), http.MethodGet, "", "sys/health", "", nil)
		health := openBaoBindingEnrollmentObject(raw)
		if status == http.StatusOK && health["version"] == "2.7.3" && health["initialized"] == true && health["sealed"] == false {
			t.Cleanup(fixture.client.CloseIdleConnections)
			return fixture
		}
		fixture.client.CloseIdleConnections()
	}
	t.Fatal("isolated OpenBao 2.7.3 did not become ready over TLS")
	return nil
}

func (f *nativeDatabaseDataFixture) admin(method, namespace, path string, value any) map[string]any {
	f.t.Helper()
	status, raw := f.request(f.t.Context(), method, namespace, path, f.root, value)
	defer clear(raw)
	if status != http.StatusOK && status != http.StatusNoContent {
		f.t.Fatalf("isolated OpenBao setup failed at %s: HTTP %d", path, status)
	}
	data, _ := openBaoBindingEnrollmentObject(raw)["data"].(map[string]any)
	return data
}

func (f *nativeDatabaseDataFixture) request(ctx context.Context, method, namespace, path, token string, value any) (int, []byte) {
	f.t.Helper()
	var raw []byte
	if value != nil {
		var err error
		raw, err = json.Marshal(value)
		if err != nil {
			f.t.Fatal("could not marshal isolated OpenBao request")
		}
		defer clear(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, f.origin+"/v1/"+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal("could not construct isolated OpenBao request")
	}
	request.Header.Set("Content-Type", "application/json")
	if namespace != "" {
		request.Header.Set("X-Vault-Namespace", namespace)
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	response, err := f.client.Do(request)
	if err != nil {
		return 0, nil
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoDatabaseDataBody+1))
	if err != nil || len(body) > maxOpenBaoDatabaseDataBody {
		clear(body)
		return 0, nil
	}
	return response.StatusCode, body
}

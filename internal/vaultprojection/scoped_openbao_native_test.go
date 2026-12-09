// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// The OpenBao identity, auth profile and ACL are native. The journal, workload
// plan, placement, profile and IAM witnesses remain controlled test inputs.
func TestScopedProjectionAgainstNativeOpenBaoACL(t *testing.T) {
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	bao := startScopedProjectionOpenBao(t, binary)
	fixture, synthetic := scopedProjectionFixtureForTest(t)
	pin := synthetic.slot.pin
	endpoint := vaultkv.Endpoint{Origin: bao.origin, KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth}
	bao.admin(http.MethodPost, "sys/mounts/iori", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	profile := bao.installProfile(pin.FederationAudience, pin.VaultAudience)
	config := Config{InstallationID: synthetic.slot.key.InstallationID, Endpoint: endpoint,
		ProfileDigest: vaultkv.OpenBaoProfileDigest(endpoint, profile.AuthMount, profile.Role, profile.RevisionDigest)}
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "service_account:" + pin.ServiceAccountID}
	policyName := PolicyName(key)
	policyPath := "sys/policies/acl/" + policyName
	entity := bao.requireString(bao.admin(http.MethodPost, "identity/entity", map[string]any{
		"name": "scoped-projection-app",
	}), "data", "id")
	alias := bao.requireString(bao.admin(http.MethodPost, "identity/entity-alias", map[string]string{
		"name": pin.ServiceAccountID, "canonical_id": entity, "mount_accessor": profile.MountAccessor,
	}), "data", "id")
	readPath := strings.Replace(secondRulePath, "secret/iori/", endpoint.KVMount+"/", 1)
	rule := vaultgrant.ACLProfile{Path: readPath, Capability: "read"}
	compile := func(rules ...vaultgrant.ACLProfile) compiledProjection {
		t.Helper()
		compiled, ok := compileProjection(Desired{Key: key, EntityID: entity, Rules: rules}, endpoint.KVMount)
		if !ok {
			t.Fatal("cannot compile exact fixture ACL")
		}
		return compiled
	}
	installed := compile(rule)
	bao.admin(http.MethodPost, policyPath, map[string]string{"policy": installed.policy})
	bao.admin(http.MethodPost, "identity/entity/id/"+entity, map[string]any{"policies": []string{policyName}})
	metadata := bao.readToken("projection-metadata", "identity/entity/id/"+entity, "identity/entity-alias/id/"+alias, policyPath)
	auth := "auth/" + profile.AuthMount
	profileToken := bao.readToken("projection-auth-profile", "sys/mounts/"+auth, auth+"/config", auth+"/role/"+profile.Role)
	if status, _ := bao.call(http.MethodPost, policyPath, metadata, map[string]string{"policy": installed.policy}); status != http.StatusForbidden {
		t.Fatalf("metadata reader unexpectedly allowed to write ACL, status %d", status)
	}
	if status, _ := bao.call(http.MethodGet, policyPath, profileToken, nil); status != http.StatusForbidden {
		t.Fatalf("auth profile reader unexpectedly allowed to read ACL, status %d", status)
	}

	native, err := NewVaultMetadataClient(VaultMetadataConfig{Endpoint: endpoint, RootCAs: bao.roots, Token: metadata,
		ProfileReadToken: profileToken, Timeout: 3 * time.Second, InstallationID: config.InstallationID,
		ProfileDigest: config.ProfileDigest, OpenBao: profile, SubjectEntityIDs: map[string]string{key.SubjectID: entity}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(native.Close)
	if err := native.VerifyProfile(t.Context()); err != nil {
		t.Fatalf("native OpenBao JWT profile mismatch: %v", err)
	}
	if subject, found, err := native.ReadSubject(t.Context(), key.SubjectID); err != nil || !found || subject.EntityID != entity {
		t.Fatalf("native OpenBao did not return the installed app identity: found=%t, err=%v", found, err)
	}
	fixture.journal.revision = Revision{Number: 5, Digest: installed.digest}
	fixture.expected = vaultgrant.AppliedProjection{Revision: "5", Digest: installed.digest}
	fixture.approved.Render[0].VaultDataPath = readPath
	fixture.query.Vault, fixture.query.Scope.VaultNamespace = endpoint, endpoint.Namespace
	applied, err := NewReader(config, workloadProjectionFixtureJournal{fixture.workloadProjectionFixture}, native)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewScopedWorkloadReader(ScopedWorkloadConfig{Slot: pin, OwnerURI: synthetic.owner.Identity,
		Applied: applied, Bindings: fixture, Witnesses: fixture, Authority: fixture})
	if err != nil {
		t.Fatal(err)
	}
	read := func(expected vaultgrant.AppliedProjection) (*workloadfederation.WorkloadProjection, error) {
		return reader.read(t.Context(), workloadobservation.VerifiedObservationOpening{}, fixture.query,
			fixture.selection, fixture.approved.DirectDelivery.SubjectTokenAudience, expected)
	}
	if got, err := read(fixture.expected); err != nil || got == nil || got.Query != fixture.query ||
		got.Expected != fixture.expected || got.Applied != fixture.expected {
		t.Fatalf("scoped read did not return the exact native ACL applied pair: %v", err)
	}
	for _, different := range []vaultgrant.AppliedProjection{
		{Revision: "6", Digest: fixture.expected.Digest}, {Revision: fixture.expected.Revision, Digest: journalTestDigest("e")},
	} {
		if got, err := read(different); got != nil || err != nil {
			t.Fatalf("scoped read accepted another applied pair: %v", err)
		}
	}
	fixture.ownerUnavailable = ScopedWorkloadAfterACL
	if got, err := read(fixture.expected); got != nil || !errors.Is(err, ErrProjectionUnavailable) ||
		len(fixture.steps) == 0 || fixture.steps[len(fixture.steps)-1] != "after-owner-IAM" {
		t.Fatalf("late IAM uncertainty did not close the read: %v, observed %v", err, fixture.steps)
	}
	fixture.ownerUnavailable = 0
	changed := compile(rule, vaultgrant.ACLProfile{Path: readPath, Capability: "create"})
	bao.admin(http.MethodPost, policyPath, map[string]string{"policy": changed.policy})
	if got, err := read(fixture.expected); got != nil || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("changed native policy was accepted with the old applied digest: %v", err)
	}
}

type scopedProjectionOpenBao struct {
	t           *testing.T
	origin      string
	root        string
	roots       *x509.CertPool
	adminClient *http.Client
}

func startScopedProjectionOpenBao(t *testing.T, binary string) *scopedProjectionOpenBao {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	dir := t.TempDir()
	root := uuid.NewString()
	command := exec.CommandContext(t.Context(), binary, "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+dir, "-dev-listen-address="+address, "-dev-root-token-id="+root)
	command.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=128MiB"}
	if err := command.Start(); err != nil {
		t.Fatalf("start isolated OpenBao 2.7.3: %v", err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
		ca, err := os.ReadFile(filepath.Join(dir, "vault-ca.pem"))
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			continue
		}
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		origin := &scopedProjectionOpenBao{t: t, origin: "https://" + address, root: root, roots: roots, adminClient: client}
		if status, health := origin.call(http.MethodGet, "sys/health", "", nil); status == http.StatusOK {
			t.Cleanup(client.CloseIdleConnections)
			if health["version"] != "2.7.3" || health["initialized"] != true || health["sealed"] != false {
				t.Fatalf("expected initialized OpenBao 2.7.3, got version %v", health["version"])
			}
			t.Log("isolated loopback TLS OpenBao 2.7.3 is ready")
			return origin
		}
		client.CloseIdleConnections()
	}
	t.Fatal("isolated TLS OpenBao did not become ready")
	return nil
}

func (b *scopedProjectionOpenBao) installProfile(issuer, audience string) *OpenBaoJWTProfile {
	b.t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.t.Fatal(err)
	}
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "native-fixture",
			"x": base64.RawURLEncoding.EncodeToString(public),
		}}})
	}))
	b.t.Cleanup(jwks.Close)
	p := &OpenBaoJWTProfile{AuthMount: "iori-jwt", Role: "iori-inline", NamespaceID: "root", Issuer: issuer,
		JWKSURL: jwks.URL + "/jwks", JWKSCAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jwks.Certificate().Raw})),
		RevisionDigest: journalTestDigest("a"), Audiences: []string{audience}, SupportedAlgorithms: []string{"EdDSA"}, TokenTTLSeconds: 10}
	auth := "auth/" + p.AuthMount
	b.admin(http.MethodPost, "sys/"+auth, map[string]any{"type": "jwt", "config": map[string]any{"case_sensitive_alias": true}})
	p.MountAccessor = b.requireString(b.admin(http.MethodGet, "sys/mounts/"+auth, nil), "data", "accessor")
	b.admin(http.MethodPost, auth+"/config", map[string]any{"jwks_url": p.JWKSURL, "jwks_ca_pem": p.JWKSCAPEM,
		"bound_issuer": issuer, "jwt_supported_algs": p.SupportedAlgorithms})
	b.admin(http.MethodPost, auth+"/role/"+p.Role, map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": p.Audiences, "token_type": "service",
		"token_policies": []string{}, "token_no_default_policy": true, "token_ttl": p.TokenTTLSeconds,
		"token_explicit_max_ttl": p.TokenTTLSeconds, "clock_skew_leeway": -1, "expiration_leeway": -1, "not_before_leeway": -1,
	})
	return p
}

func (b *scopedProjectionOpenBao) readToken(name string, paths ...string) string {
	b.t.Helper()
	var policy strings.Builder
	for _, path := range paths {
		caps := `"read"`
		if strings.HasPrefix(path, "sys/mounts/") {
			caps += `, "sudo"`
		}
		fmt.Fprintf(&policy, "path %q { capabilities = [%s] }\n", path, caps)
	}
	b.admin(http.MethodPost, "sys/policies/acl/"+name, map[string]string{"policy": policy.String()})
	return b.requireString(b.admin(http.MethodPost, "auth/token/create", map[string]any{
		"policies": []string{name}, "no_default_policy": true, "ttl": "60s",
	}), "auth", "client_token")
}

func (b *scopedProjectionOpenBao) requireString(reply map[string]any, section, field string) string {
	b.t.Helper()
	fields, _ := reply[section].(map[string]any)
	value, _ := fields[field].(string)
	if value == "" {
		b.t.Fatalf("native OpenBao response is missing %s.%s", section, field)
	}
	return value
}

func (b *scopedProjectionOpenBao) admin(method, path string, input any) map[string]any {
	b.t.Helper()
	status, response := b.call(method, path, b.root, input)
	if status != http.StatusOK && status != http.StatusNoContent {
		b.t.Fatalf("provision isolated OpenBao %s %s: HTTP %d", method, path, status)
	}
	return response
}

func (b *scopedProjectionOpenBao) call(method, path, token string, input any) (int, map[string]any) {
	b.t.Helper()
	var raw []byte
	if input != nil {
		var err error
		raw, err = json.Marshal(input)
		if err != nil {
			b.t.Fatal(err)
		}
	}
	request, err := http.NewRequestWithContext(b.t.Context(), method, b.origin+"/v1/"+path, bytes.NewReader(raw))
	if err != nil {
		b.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	response, err := b.adminClient.Do(request)
	if err != nil {
		return 0, nil
	}
	defer response.Body.Close()
	var reply map[string]any
	_ = json.NewDecoder(response.Body).Decode(&reply)
	return response.StatusCode, reply
}

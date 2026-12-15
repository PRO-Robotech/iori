// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package testopenbao starts a disposable OpenBao fixture for Go tests.
package testopenbao

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	fixtureJWTMount = "iori-jwt"
	fixtureJWTRole  = "iori-inline"
)

type Config struct {
	KVMount, Issuer, Audience, ServiceAccountID string
	Target                                      vaultkv.Target
	DataPath                                    string
	Data                                        map[string]string

	// JWT supplies a live issuer's public pins. Nil keeps the metadata-only
	// profile with its own disposable JWKS.
	JWT *JWTIssuerProfile
}

// JWTIssuerProfile pins the exact public key endpoint, TLS trust, signing
// algorithm and declared revision for a live OAuth issuer. Issuer and audience
// come from Config. The caller retains ownership of the external issuer.
type JWTIssuerProfile struct {
	JWKSURL, JWKSCAPEM, SigningAlgorithm, RevisionDigest string
}

// Profile mirrors the installed JWT profile inputs. Its underlying struct
// converts to vaultprojection.OpenBaoJWTProfile in the caller without making
// the fixture import the package it is used to test.
type Profile struct {
	AuthMount, MountAccessor, NamespaceID, Role string
	Issuer, JWKSURL, JWKSCAPEM, RevisionDigest  string
	Audiences, SupportedAlgorithms              []string
	TokenTTLSeconds                             int
	Local                                       bool
}

type Fixture struct {
	Endpoint      vaultkv.Endpoint
	Profile       Profile
	ProfileDigest string
	EntityID      string
	CAFile        string

	t           *testing.T
	origin      string
	root        string
	roots       *x509.CertPool
	adminClient *http.Client
	aliasID     string
	policyPath  string
	metadata    string
	profileRead string
}

// Open mounts KV v2 and publishes exactly the caller's canonical workload
// route at physical version one. It then installs the JWT profile and the
// exact service-account alias on the disposable loopback server.
func Open(t *testing.T, cfg Config) *Fixture {
	t.Helper()
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	endpoint := vaultkv.Endpoint{Origin: "https://127.0.0.1", KVMount: cfg.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	var kv vaultkv.Client
	dataPath, err := kv.Path(cfg.Target)
	if err != nil || cfg.Target.RetireOperationID != "" || endpoint.Validate() != nil ||
		cfg.DataPath != cfg.KVMount+"/data/"+dataPath || !jwsv1.ValidID(cfg.ServiceAccountID) ||
		cfg.Issuer == "" || cfg.Audience == "" || len(cfg.Data) == 0 {
		t.Fatal("native OpenBao fixture requires one exact published workload route and identity")
	}
	if cfg.JWT != nil && !validLiveJWTIssuerProfile(endpoint, cfg.Issuer, cfg.Audience, *cfg.JWT) {
		t.Fatal("native OpenBao fixture requires the live issuer's exact HTTPS and public signing pins")
	}
	for key := range cfg.Data {
		if !vaultinput.ValidKey(key) {
			t.Fatal("invalid native OpenBao fixture data key")
		}
	}
	b := start(t, binary)
	endpoint.Origin = b.origin
	b.Endpoint = endpoint
	b.admin(http.MethodPost, "sys/mounts/"+cfg.KVMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	written := b.admin(http.MethodPost, cfg.DataPath, map[string]any{"options": map[string]int{"cas": 0}, "data": cfg.Data})
	data, _ := written["data"].(map[string]any)
	if data["version"] != float64(1) {
		t.Fatal("native OpenBao fixture did not publish physical version one")
	}
	b.Profile = b.installProfile(cfg.Issuer, cfg.Audience, cfg.JWT)
	b.ProfileDigest = vaultkv.OpenBaoProfileDigest(endpoint, b.Profile.AuthMount, b.Profile.Role, b.Profile.RevisionDigest)
	if b.ProfileDigest == "" {
		t.Fatal("native OpenBao fixture profile digest unavailable")
	}
	b.EntityID = b.requireString(b.admin(http.MethodPost, "identity/entity", map[string]string{
		"name": "scoped-projection-app",
	}), "data", "id")
	b.aliasID = b.requireString(b.admin(http.MethodPost, "identity/entity-alias", map[string]string{
		"name": cfg.ServiceAccountID, "canonical_id": b.EntityID, "mount_accessor": b.Profile.MountAccessor,
	}), "data", "id")
	return b
}

func (b *Fixture) Roots() *x509.CertPool { return b.roots.Clone() }

// InstallPolicy attaches the one managed ACL to the fixture entity and checks
// that both independent production read roles lack the other role's access.
func (b *Fixture) InstallPolicy(name, policy string) {
	b.t.Helper()
	if b.policyPath != "" || !jwsv1.ValidID(name) || policy == "" {
		b.t.Fatal("native OpenBao fixture requires a single managed ACL")
	}
	b.policyPath = "sys/policies/acl/" + name
	payload := map[string]any{"policy": policy, "cas": -1, "cas_required": true}
	b.admin(http.MethodPost, b.policyPath, payload)
	b.admin(http.MethodPost, "identity/entity/id/"+b.EntityID, map[string]any{"policies": []string{name}})
	b.metadata = b.scopedToken("projection-metadata", b.identityPolicy()+policyRules(b.policyPath, `"read"`))
	auth := "auth/" + b.Profile.AuthMount
	b.profileRead = b.scopedToken("projection-auth-profile",
		policyRules("sys/mounts/"+auth, `"read", "sudo"`)+policyRules(auth+"/config", `"read"`)+policyRules(auth+"/role/"+b.Profile.Role, `"read"`))
	payload["cas"] = 1
	if status, _ := b.call(http.MethodPost, b.policyPath, b.metadata, payload); status != http.StatusForbidden {
		b.t.Fatalf("metadata reader unexpectedly allowed to write ACL, status %d", status)
	}
	if status, _ := b.call(http.MethodGet, b.policyPath, b.profileRead, nil); status != http.StatusForbidden {
		b.t.Fatalf("auth profile reader unexpectedly allowed to read ACL, status %d", status)
	}
}

// WithReaderCredentials supplies only the two independent credentials needed
// to build a native metadata reader. The administrative token stays private.
func (b *Fixture) WithReaderCredentials(use func(metadata, profileRead string)) {
	b.t.Helper()
	if b.metadata == "" || b.profileRead == "" || use == nil {
		b.t.Fatal("native OpenBao fixture requires installed ACL readers")
	}
	use(b.metadata, b.profileRead)
}

// WithWriterCredentials supplies a separate one-policy writer for the stock
// reconciler and the independent profile reader.
func (b *Fixture) WithWriterCredentials(use func(metadataWriter, profileRead string)) {
	b.t.Helper()
	if b.policyPath == "" || b.profileRead == "" || use == nil {
		b.t.Fatal("native OpenBao fixture requires its managed ACL before creating a writer")
	}
	writer := b.scopedToken("projection-metadata-writer", b.identityPolicy()+policyRules(b.policyPath, `"read", "create", "update"`))
	use(writer, b.profileRead)
}

func (b *Fixture) identityPolicy() string {
	return policyRules("identity/entity/id/"+b.EntityID, `"read"`) + policyRules("identity/entity-alias/id/"+b.aliasID, `"read"`)
}

func policyRules(path, capabilities string) string {
	return fmt.Sprintf("path %q { capabilities = [%s] }\n", path, capabilities)
}

func start(t *testing.T, binary string, options ...string) *Fixture {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	dir := t.TempDir()
	root := uuid.NewString()
	args := []string{"server", "-dev", "-dev-tls", "-dev-no-store-token", "-dev-tls-cert-dir=" + dir, "-dev-listen-address=" + address}
	command := exec.CommandContext(t.Context(), binary, append(args, options...)...)
	command.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=128MiB", "BAO_DEV_ROOT_TOKEN_ID=" + root}
	if err := command.Start(); err != nil {
		t.Fatalf("start isolated OpenBao 2.7.3: %v", err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline) && t.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
		caFile := filepath.Join(dir, "vault-ca.pem")
		ca, err := os.ReadFile(caFile)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(ca) {
			continue
		}
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		origin := &Fixture{CAFile: caFile, t: t, origin: "https://" + address, root: root, roots: roots, adminClient: client}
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

func validLiveJWTIssuerProfile(endpoint vaultkv.Endpoint, issuer, audience string, cfg JWTIssuerProfile) bool {
	origin, err := ioriclient.NormalizeOrigin(issuer)
	if err != nil || origin != issuer || audience == "" || strings.ContainsFunc(audience, unicode.IsSpace) ||
		vaultkv.OpenBaoProfileDigest(endpoint, fixtureJWTMount, fixtureJWTRole, cfg.RevisionDigest) == "" {
		return false
	}
	jwks, err := url.Parse(cfg.JWKSURL)
	if err != nil || len(cfg.JWKSURL) > 4096 || jwks.Scheme != "https" || len(jwks.Path) < 2 ||
		jwks.Path != path.Clean(jwks.Path) || jwks.EscapedPath() != jwks.Path || cfg.JWKSURL != issuer+jwks.Path ||
		!validJWKSCertificates(cfg.JWKSCAPEM) {
		return false
	}
	switch cfg.SigningAlgorithm {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
		return true
	default:
		return false
	}
}

func validJWKSCertificates(raw string) bool {
	if len(raw) == 0 || len(raw) > 128<<10 {
		return false
	}
	rest := bytes.TrimSpace([]byte(raw))
	count := 0
	for len(rest) != 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		rest = bytes.TrimSpace(next)
		count++
	}
	return count != 0
}

func (b *Fixture) metadataJWKS() JWTIssuerProfile {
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
	return JWTIssuerProfile{
		JWKSURL: jwks.URL + "/jwks", JWKSCAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jwks.Certificate().Raw})),
		RevisionDigest: "sha256:" + strings.Repeat("a", 64), SigningAlgorithm: "EdDSA",
	}
}

func (b *Fixture) installProfile(issuer, audience string, live *JWTIssuerProfile) Profile {
	b.t.Helper()
	var pins JWTIssuerProfile
	if live == nil {
		pins = b.metadataJWKS()
	} else {
		pins = *live
	}
	p := Profile{
		AuthMount: fixtureJWTMount, Role: fixtureJWTRole, NamespaceID: "root", Issuer: issuer,
		JWKSURL: pins.JWKSURL, JWKSCAPEM: pins.JWKSCAPEM, RevisionDigest: pins.RevisionDigest,
		Audiences: []string{audience}, SupportedAlgorithms: []string{pins.SigningAlgorithm}, TokenTTLSeconds: 10,
	}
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
	if live != nil {
		data, _ := b.admin(http.MethodGet, auth+"/config", nil)["data"].(map[string]any)
		algorithms, _ := data["jwt_supported_algs"].([]any)
		if data["bound_issuer"] != p.Issuer || data["jwks_url"] != p.JWKSURL || data["jwks_ca_pem"] != p.JWKSCAPEM ||
			len(algorithms) != 1 || algorithms[0] != pins.SigningAlgorithm {
			b.t.Fatal("native OpenBao did not retain the exact live issuer and JWKS configuration")
		}
	}
	return p
}

func (b *Fixture) scopedToken(name, policy string) string {
	b.t.Helper()
	b.admin(http.MethodPost, "sys/policies/acl/"+name, map[string]string{"policy": policy})
	return b.requireString(b.admin(http.MethodPost, "auth/token/create", map[string]any{
		"policies": []string{name}, "no_default_policy": true, "ttl": "60s",
	}), "auth", "client_token")
}

func (b *Fixture) requireString(reply map[string]any, section, field string) string {
	b.t.Helper()
	fields, _ := reply[section].(map[string]any)
	value, _ := fields[field].(string)
	if value == "" {
		b.t.Fatalf("native OpenBao response is missing %s.%s", section, field)
	}
	return value
}

func (b *Fixture) admin(method, path string, input any) map[string]any {
	b.t.Helper()
	status, response := b.call(method, path, b.root, input)
	if status != http.StatusOK && status != http.StatusNoContent {
		b.t.Fatalf("provision isolated OpenBao %s %s: HTTP %d", method, path, status)
	}
	return response
}

func (b *Fixture) call(method, path, token string, input any) (int, map[string]any) {
	b.t.Helper()
	return b.callWithHeaders(method, path, token, input, nil)
}

func (b *Fixture) callWithHeaders(method, path, token string, input any, headers http.Header) (int, map[string]any) {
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
	for name, values := range headers {
		request.Header[name] = values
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
	_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply)
	return response.StatusCode, reply
}

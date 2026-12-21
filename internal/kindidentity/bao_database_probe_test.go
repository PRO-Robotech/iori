// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const databaseDataProbeFixtureAccountUID = "e1af6493-0c89-4ef6-a489-58c5aa08aa83"

func TestOpenBaoNativeDatabaseDataProbeCredentials(t *testing.T) {
	bao, root, tlsCA := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	cfg, desired := databaseDataEnrollmentFixture(bao.origin)
	cfg.TLSCA = tlsCA
	health, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerSPKISHA256 = sha256.Sum256(health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	health.Body.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(tlsCA) {
		t.Fatal("invalid fixture CA")
	}

	var issuerID string
	cfg.Anchors, issuerID = nativeDatabaseEnrollmentCA(t, bao, root)
	publication := &desired.Publication
	roleName, err := dborderowner.OpenBaoDatabaseDataRoleName(publication.Enrollment.Generation, publication.Binding.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	desired.CertificatePEM, _ = nativeDatabaseEnrollmentCertificate(t, bao, root, issuerID, roleName)
	leaf, err := x509.ParseCertificate(decodeKindPKIPEM(desired.CertificatePEM, "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	desired.CertificateSPKISHA256 = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	delegation, err := planDatabaseDataEnrollment(cfg, desired)
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	controller := FoundationAuditor()
	probeController := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-api"}
	proxy := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-proxy"}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	probeJWT := databaseDataProbeFixtureJWT(t, probeController, DatabaseDataProbeAudience)
	proxyJWT := databaseDataProbeFixtureJWT(t, proxy, DatabaseDataProbeAudience)
	tokens := map[string]databaseDataProbeReviewCredential{
		DatabaseDataProbeAudience: {jwt: probeJWT, role: probeController, uid: databaseDataProbeFixtureAccountUID},
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{issuers.policy, issuers.binding, delegation.delegation.Reader, delegation.delegation.Writer} {
		tokens[role.Audience] = databaseDataProbeReviewCredential{
			jwt: databaseEnrollmentFixtureJWT(t, role.Audience), role: controller, uid: fixtureControllerUID,
		}
	}
	var reviews atomic.Int64
	var reviewProxy atomic.Bool
	reviewControllerToken := databaseDataProbeTokenReview(tokens, reviewer, &reviews)
	reviewProxyToken := databaseDataProbeTokenReview(map[string]databaseDataProbeReviewCredential{
		DatabaseDataProbeAudience: {jwt: proxyJWT, role: proxy, uid: databaseDataProbeFixtureAccountUID},
	}, reviewer, &reviews)
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reviewProxy.Load() {
			reviewProxyToken(w, r)
			return
		}
		reviewControllerToken(w, r)
	}))
	defer kube.Close()
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}
	write := func(path string, value any) {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) map[string]any {
		t.Helper()
		data, err := bao.readDatabaseEnrollmentRecord(ctx, root, path)
		if err != nil || data == nil {
			t.Fatalf("could not read fixture state at %s: %v", path, err)
		}
		return data
	}
	base := publication.Vault.Namespace + "/"
	namespacePath := databaseEnrollmentNamespacePath(publication.Vault.Namespace)
	write(namespacePath, map[string]any{"custom_metadata": map[string]string{"iori_database_generation": publication.Enrollment.Generation}})
	write(base+"sys/mounts/"+databaseBindingMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	write(base+publication.Binding.Reference.Path, map[string]any{"data": map[string]string{"dsn": "fixture-private"}})
	publication.Enrollment.NamespaceID = read(namespacePath)["id"].(string)
	publication.Enrollment.MountAccessor = read(base + "sys/mounts/" + databaseBindingMount)["accessor"].(string)
	if err := bao.call(ctx, http.MethodPost, "auth/token/revoke-self", root, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg.KubernetesJWT = func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		if audience != "iori://kind/"+role || tokens[audience].role != controller {
			return "", time.Time{}, errors.New("unexpected controller audience")
		}
		current, err := confirmDatabaseDataEnrollment(ctx, cfg, desired)
		if err != nil || !current.Assignment.sameAssignment(before) {
			return "", time.Time{}, dborderowner.ErrUnavailable
		}
		return tokens[audience].jwt, current.Assignment.ValidUntil, nil
	}
	cfg.Confirm = func(_ context.Context, key dborderowner.Key) (DatabaseDataEnrollmentConfirmation, error) {
		if key != publication.Key {
			return DatabaseDataEnrollmentConfirmation{}, dborderowner.ErrDenied
		}
		return databaseDataEnrollmentFact(cfg, desired), nil
	}
	entry, err := ReconcileBaoDatabaseDataEnrollment(ctx, cfg, desired)
	if err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(probeJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := NewBaoDatabaseDataProbeCredentials(BaoDatabaseDataProbeCredentialsConfig{
		Scope: cfg.Scope, Vault: publication.Vault, VaultPathPrefix: cfg.VaultPathPrefix, RootCAs: roots,
		ServerSPKISHA256: cfg.ServerSPKISHA256, ProjectedTokenPath: tokenFile, KubernetesIssuer: "https://fixture.kubernetes",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	pin := dborderowner.OpenBaoDatabaseDataFencePin{Scope: cfg.Scope, Vault: publication.Vault, Path: publication.Binding.Reference.Path,
		Role: roleName, ServerSPKISHA256: cfg.ServerSPKISHA256, Enrollment: entry}
	routes, err := databaseDataProbeRoutes(pin)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(route databaseDataProbeRoute) dborderowner.OpenBaoBindingEnrollmentCredential {
		t.Helper()
		probe := dborderowner.OpenBaoDatabaseDataProbe{Pin: pin, Vault: route.vault, Path: route.path}
		credential, err := source.ReadCredential(ctx, probe)
		if err != nil || credential.Vault != route.vault || credential.Path != route.path || credential.Token == "" {
			t.Fatalf("could not issue a credential for %s: %v", route.path, err)
		}
		return credential
	}
	request := func(method, namespace, path, token string) int {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		req, err := http.NewRequestWithContext(ctx, method, bao.origin+"/v1/"+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Vault-Namespace", namespace)
		req.Header.Set("X-Vault-Token", token)
		res, err := bao.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	seen := map[[sha256.Size]byte]bool{}
	for _, route := range routes {
		credential := issue(route)
		digest := sha256.Sum256([]byte(credential.Token))
		if seen[digest] {
			t.Fatal("a readback token was reused")
		}
		seen[digest] = true
		if status := request(http.MethodGet, route.vault.Namespace, route.path, credential.Token); status != http.StatusOK {
			t.Fatalf("the exact probe %s returned HTTP %d", route.path, status)
		}
		if status := request(http.MethodGet, route.vault.Namespace, route.path, credential.Token); status != http.StatusForbidden {
			t.Fatalf("a spent probe token returned HTTP %d", status)
		}
	}
	for _, target := range []struct {
		method, path, namespace string
	}{
		{http.MethodGet, routes[1].path, routes[1].vault.Namespace},
		{http.MethodGet, pin.Path, pin.Vault.Namespace},
		{http.MethodPost, routes[0].path, routes[0].vault.Namespace},
		{http.MethodPost, "auth/token/create-orphan", routes[0].vault.Namespace},
		{http.MethodPost, "auth/" + databaseDataCertMount + "/login", pin.Vault.Namespace},
		{http.MethodPost, "sys/policies/acl/" + roleName, pin.Vault.Namespace},
	} {
		credential := issue(routes[0])
		// Cert login is unauthenticated in OpenBao, so it may respond with a
		// request error for the absent client cert. Every authenticated API
		// operation here must be denied by the probe policy.
		status := request(target.method, target.namespace, target.path, credential.Token)
		if (target.path != "auth/"+databaseDataCertMount+"/login" && status != http.StatusForbidden) || status == http.StatusOK {
			t.Fatalf("the namespace probe authorized %s %s: HTTP %d", target.method, target.path, status)
		}
	}

	for _, name := range []string{issuers.policy.Name, issuers.binding.Name, delegation.delegation.Reader.Name, delegation.delegation.Writer.Name} {
		login, err := json.Marshal(map[string]string{"role": name, "jwt": probeJWT})
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/login", "", login, nil); err == nil {
			t.Fatal("the data probe JWT was authorized for a platform enrollment role")
		}
	}
	checkDatabaseDataProbeRoleBinding(t, bao, cfg, desired, pin, proxy)

	before := reviews.Load()
	candidate := dborderowner.OpenBaoDatabaseDataProbe{Pin: pin, Vault: pin.Vault, Path: pin.Path}
	if credential, err := source.ReadCredential(ctx, candidate); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" || reviews.Load() != before {
		t.Fatal("a data path went through readback credential issuance")
	}
	if err := os.WriteFile(tokenFile, []byte(proxyJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	candidate.Vault, candidate.Path = routes[0].vault, routes[0].path
	if credential, err := source.ReadCredential(ctx, candidate); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" || reviews.Load() != before {
		t.Fatal("a rotated file bound to the former iori-proxy service account reached OpenBao")
	}
	reviewProxy.Store(true)
	login, err := json.Marshal(map[string]string{"role": routes[0].roleName(pin), "jwt": proxyJWT})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/login", "", login, nil); err == nil ||
		!strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("OpenBao did not deny the former iori-proxy service account: %v", err)
	}
}

func checkDatabaseDataProbeRoleBinding(t *testing.T, bao baoClient, cfg DatabaseDataEnrollmentReconcileConfig,
	desired DatabaseDataEnrollmentDesired, pin dborderowner.OpenBaoDatabaseDataFencePin, proxy FoundationRole,
) {
	t.Helper()
	ctx := t.Context()
	current, err := confirmDatabaseDataEnrollment(ctx, cfg, desired)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, cfg.KubernetesJWT, current.Assignment)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := databaseDataProbeRoles(pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		data, err := bao.readDatabaseEnrollmentRecord(ctx, issuer.policyToken, role.RolePath)
		if err != nil || !matchesDatabaseManagedKubernetesRole(data, role) ||
			!baoAuditSingleton(data["bound_service_account_names"], "iori-api") ||
			!baoAuditSingleton(data["bound_service_account_namespaces"], "prt-iori") {
			t.Fatalf("data probe role %s does not bind the infrastructure controller: %v", role.Name, err)
		}
		data["bound_service_account_names"] = []any{proxy.ServiceAccount}
		if matchesDatabaseManagedKubernetesRole(data, role) {
			t.Fatalf("data probe role %s matched the former iori-proxy binding", role.Name)
		}
	}
	const unusedRole = databaseDataProbeRolePrefix + "00000000000000000000000000000000"
	params := databaseDataProbeAuth().parameters(unusedRole, 1)
	params["bound_service_account_names"] = proxy.ServiceAccount
	body, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	path := databaseEnrollmentAuthPrefix + "/role/" + unusedRole
	if err := bao.call(ctx, http.MethodPost, path, issuer.bindingToken, body, nil); err == nil ||
		!strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("the role issuer did not deny a new iori-proxy data probe role: %v", err)
	}
}

func databaseDataProbeFixtureJWT(t *testing.T, role FoundationRole, audience string) string {
	t.Helper()
	now := time.Now()
	raw, err := json.Marshal(map[string]any{
		"iss": "https://fixture.kubernetes", "sub": "system:serviceaccount:" + role.Namespace + ":" + role.ServiceAccount,
		"aud": []string{audience}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace": role.Namespace, "serviceaccount": map[string]string{"name": role.ServiceAccount, "uid": databaseDataProbeFixtureAccountUID},
			"pod": map[string]string{"name": role.ServiceAccount + "-0", "uid": "a493135b-7740-4ad1-8309-3db7dc4af61c"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

type databaseDataProbeReviewCredential struct {
	jwt  string
	role FoundationRole
	uid  string
}

func databaseDataProbeTokenReview(tokens map[string]databaseDataProbeReviewCredential, reviewer string, calls *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var review struct {
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer "+reviewer || json.NewDecoder(r.Body).Decode(&review) != nil || len(review.Spec.Audiences) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		token := tokens[review.Spec.Audiences[0]]
		status := map[string]any{"authenticated": false}
		if token.jwt != "" && review.Spec.Token == token.jwt {
			status = map[string]any{"authenticated": true, "audiences": review.Spec.Audiences, "user": map[string]string{
				"username": "system:serviceaccount:" + token.role.Namespace + ":" + token.role.ServiceAccount, "uid": token.uid,
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "status": status})
	}
}

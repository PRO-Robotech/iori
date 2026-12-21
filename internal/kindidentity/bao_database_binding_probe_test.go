// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoNativeDatabaseBindingProbeCredentials(t *testing.T) {
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	dataCfg, desired := databaseDataEnrollmentFixture(bao.origin)
	publication := &desired.Publication
	health, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	serverPin := sha256.Sum256(health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	health.Body.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture CA")
	}
	cfg := DatabaseBindingEnrollmentReconcileConfig{Scope: dataCfg.Scope, OpenBaoOrigin: bao.origin,
		VaultPathPrefix: dataCfg.VaultPathPrefix, TLSCA: ca, ServerSPKISHA256: serverPin}
	criteria := dborderowner.OpenBaoBindingRead{Scope: cfg.Scope, Vault: publication.Vault, Version: "1",
		Path: strings.Replace(publication.Binding.Reference.Path, "/data/", "/subkeys/", 1)}
	roles, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}

	controller := FoundationAuditor()
	probeController := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-api"}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	probeJWT := databaseDataProbeFixtureJWT(t, probeController, DatabaseBindingProbeAudience)
	tokens := map[string]databaseDataProbeReviewCredential{
		DatabaseBindingProbeAudience: {jwt: probeJWT, role: probeController, uid: databaseDataProbeFixtureAccountUID},
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{roles.policy, roles.binding} {
		tokens[role.Audience] = databaseDataProbeReviewCredential{
			jwt: databaseEnrollmentFixtureJWT(t, role.Audience), role: controller, uid: fixtureControllerUID,
		}
	}
	var reviews atomic.Int64
	var reviewHandler atomic.Pointer[http.HandlerFunc]
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := reviewHandler.Load()
		if handler == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		(*handler).ServeHTTP(w, r)
	}))
	defer kube.Close()
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}

	base := publication.Vault.Namespace + "/"
	write := func(path string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, root, raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) map[string]any {
		t.Helper()
		state, err := bao.readDatabaseEnrollmentRecord(ctx, root, path)
		if err != nil || state == nil {
			t.Fatalf("fixture could not read %s: %v", path, err)
		}
		return state
	}
	nsPath := databaseEnrollmentNamespacePath(publication.Vault.Namespace)
	write(nsPath, map[string]any{"custom_metadata": map[string]string{"iori_database_generation": publication.Enrollment.Generation}})
	write(base+"sys/mounts/"+databaseBindingMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	write(base+publication.Binding.Reference.Path, map[string]any{"data": map[string]string{"ca": "private-fixture-ca", "dsn": "private-fixture-dsn"}})
	publication.Enrollment.NamespaceID = read(nsPath)["id"].(string)
	publication.Enrollment.MountAccessor = read(base + "sys/mounts/" + databaseBindingMount)["accessor"].(string)
	pin, err := BaoDatabaseMetadataPin(criteria, cfg.VaultPathPrefix, publication.Enrollment, serverPin)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planDatabaseBindingEnrollment(cfg, pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{plan.delegation.Reader, plan.delegation.Writer} {
		tokens[role.Audience] = databaseDataProbeReviewCredential{
			jwt: databaseEnrollmentFixtureJWT(t, role.Audience), role: controller, uid: fixtureControllerUID,
		}
	}
	handler := databaseDataProbeTokenReview(tokens, reviewer, &reviews)
	reviewHandler.Store(&handler)
	if err := bao.call(ctx, http.MethodPost, "auth/token/revoke-self", root, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg.KubernetesJWT = func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		if audience != "iori://kind/"+role || tokens[audience].role != controller {
			return "", time.Time{}, dborderowner.ErrDenied
		}
		current, err := confirmDatabaseBindingEnrollment(ctx, cfg, pin)
		if err != nil || !current.sameAssignment(before) {
			return "", time.Time{}, dborderowner.ErrUnavailable
		}
		return tokens[audience].jwt, current.ValidUntil, nil
	}
	pinActive := false
	cfg.Confirm = func(_ context.Context, requested dborderowner.OpenBaoBindingFenceRequest) (DatabaseBindingEnrollmentConfirmation, error) {
		if requested != plan.probes.pin || !pinActive {
			return DatabaseBindingEnrollmentConfirmation{}, dborderowner.ErrDenied
		}
		return DatabaseBindingEnrollmentConfirmation{Pin: pin, Assignment: databaseDataEnrollmentFact(dataCfg, desired).Assignment}, nil
	}
	if err := ReconcileBaoDatabaseBindingEnrollment(ctx, cfg, pin); err == nil || reviews.Load() != 0 {
		t.Fatal("unconfirmed publication authorized native login")
	}
	pinActive = true
	if err := ReconcileBaoDatabaseBindingEnrollment(ctx, cfg, pin); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileBaoDatabaseBindingEnrollment(ctx, cfg, pin); err != nil {
		t.Fatalf("could not retry completed metadata enrollment: %v", err)
	}

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(probeJWT), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials, err := NewBaoDatabaseBindingCredentials(BaoDatabaseDataProbeCredentialsConfig{
		Scope: cfg.Scope, Vault: publication.Vault, VaultPathPrefix: cfg.VaultPathPrefix, RootCAs: roots,
		ServerSPKISHA256: serverPin, ProjectedTokenPath: tokenFile, KubernetesIssuer: "https://fixture.kubernetes",
	}, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer credentials.Close()
	checkNativeDatabaseBindingReadbacks(t, bao, credentials, publication.Binding.Reference.Path)
	checkNativeDatabaseBindingIssue(t, bao, credentials)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entries := []dborderowner.OpenBaoBindingIssuerEnrollment{pin.Enrollment.Enrollment}
	fence, err := dborderowner.NewOpenBaoBindingFence(dborderowner.OpenBaoBindingFenceConfig{
		Reader: dborderowner.OpenBaoBindingEnrollmentReaderConfig{Scope: cfg.Scope, Vault: publication.Vault, VaultPathPrefix: cfg.VaultPathPrefix,
			RootCAs: roots, ServerSPKISHA256: serverPin, Timeout: time.Second, Enrollments: entries, ReadCredential: credentials.ReadCredential},
		EnvironmentScoped: true, Generation: pin.Generation, MountAccessor: pin.MountAccessor, LeasePublicKey: publicKey,
		Enrollments: []dborderowner.OpenBaoBindingFenceEnrollment{pin.Enrollment},
		ReadLease: func(_ context.Context, request dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
			expected := plan.probes.pin
			expected.Challenge = request.Challenge
			if expected != request || request.Challenge == ([sha256.Size]byte{}) {
				return dborderowner.OpenBaoBindingSignedFenceLease{}, dborderowner.ErrDenied
			}
			now := time.Now().UTC()
			lease := dborderowner.OpenBaoBindingFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(15 * time.Second)}
			body, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(lease)
			if err != nil {
				return dborderowner.OpenBaoBindingSignedFenceLease{}, err
			}
			return dborderowner.OpenBaoBindingSignedFenceLease{Lease: lease, Signature: ed25519.Sign(privateKey, body)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	issue, err := dborderowner.NewOpenBaoBindingIssuer(dborderowner.OpenBaoBindingIssuerConfig{
		Scope: cfg.Scope, Vault: publication.Vault, VaultPathPrefix: cfg.VaultPathPrefix, EnvironmentScoped: true,
		RootCAs: roots, ServerSPKISHA256: serverPin, Timeout: time.Second, TokenTTL: databaseBindingMetadataTTL,
		Enrollments: entries, Credential: credentials.Credential, VerifyReadEnrollment: fence.VerifyReadEnrollment,
	})
	if err != nil {
		t.Fatal(err)
	}
	observe, err := dborderowner.NewOpenBaoDatabaseBindingObserver(dborderowner.OpenBaoDatabaseBindingConfig{
		Scope: cfg.Scope, Vault: publication.Vault, VaultPathPrefix: cfg.VaultPathPrefix, EnvironmentScoped: true,
		RootCAs: roots, Timeout: time.Second, Issue: issue,
	})
	if err != nil {
		t.Fatal(err)
	}
	observation, err := observe(ctx, *publication)
	if err != nil || !slices.Equal(observation.Fields, []string{"ca", "dsn"}) || observation.Enrollment != publication.Enrollment ||
		observation.Reference != publication.Binding.Reference {
		t.Fatalf("native metadata fence, issuance and readback failed: %v", err)
	}

	proxy := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-proxy"}
	probeRoles := checkNativeDatabaseBindingProbeRoles(t, bao, cfg, plan.probes, proxy)
	proxyJWT := databaseDataProbeFixtureJWT(t, proxy, DatabaseBindingProbeAudience)
	dataProbeJWT := databaseDataProbeFixtureJWT(t, probeController, DatabaseDataProbeAudience)
	for _, input := range []struct {
		name, jwt string
	}{
		{"former service account", proxyJWT},
		{"data probe audience", dataProbeJWT},
	} {
		before := reviews.Load()
		if err := os.WriteFile(tokenFile, []byte(input.jwt), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := credentials.probe.readJWT(); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("the local token validator accepted a projected token for the %s: %v", input.name, err)
		}
		entry := pin.Enrollment.Enrollment
		if credential, err := credentials.ReadCredential(ctx, entry, plan.probes.namespace.path); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" {
			t.Fatalf("metadata readback accepted a projected token for the %s: %v", input.name, err)
		}
		if credential, err := credentials.Credential(ctx, entry); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" {
			t.Fatalf("metadata issuance accepted a projected token for the %s: %v", input.name, err)
		}
		if reviews.Load() != before {
			t.Fatalf("a projected token for the %s triggered a Kubernetes TokenReview", input.name)
		}
	}

	// Kubernetes authenticates the former service account's binding JWT.
	// OpenBao must deny that identity for every installed binding probe role.
	proxyReview := databaseDataProbeTokenReview(map[string]databaseDataProbeReviewCredential{
		DatabaseBindingProbeAudience: {jwt: proxyJWT, role: proxy, uid: databaseDataProbeFixtureAccountUID},
	}, reviewer, &reviews)
	reviewHandler.Store(&proxyReview)
	for _, role := range probeRoles {
		login, err := json.Marshal(map[string]string{"role": role.Name, "jwt": proxyJWT})
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/login", "", login, nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("OpenBao did not deny the former iori-proxy service account for %s: %v", role.Name, err)
		}
	}
}

func checkNativeDatabaseBindingProbeRoles(t *testing.T, bao baoClient, cfg DatabaseBindingEnrollmentReconcileConfig,
	plan databaseBindingProbePlan, proxy FoundationRole,
) []DatabaseEnrollmentKubernetesRole {
	t.Helper()
	ctx := t.Context()
	current, err := confirmDatabaseBindingEnrollment(ctx, cfg, plan.pin)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, cfg.KubernetesJWT, current)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := plan.roles()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		data, err := bao.readDatabaseEnrollmentRecord(ctx, issuer.policyToken, role.RolePath)
		if err != nil || !matchesDatabaseManagedKubernetesRole(data, role) || data["audience"] != DatabaseBindingProbeAudience ||
			!baoAuditSingleton(data["bound_service_account_names"], "iori-api") ||
			!baoAuditSingleton(data["bound_service_account_namespaces"], "prt-iori") {
			t.Fatalf("binding probe role %s does not bind the infrastructure controller: %v", role.Name, err)
		}
		data["bound_service_account_names"] = []any{proxy.ServiceAccount}
		if matchesDatabaseManagedKubernetesRole(data, role) {
			t.Fatalf("binding probe role %s matched the former iori-proxy binding", role.Name)
		}
	}
	for _, role := range []struct {
		prefix string
		uses   int
	}{
		{databaseBindingReadRolePrefix, 1},
		{databaseBindingIssueRolePrefix, 0},
	} {
		name := role.prefix + "00000000000000000000000000000000"
		params := databaseBindingProbeAuth().parameters(name, role.uses)
		params["bound_service_account_names"] = proxy.ServiceAccount
		body, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/role/"+name, issuer.bindingToken, body, nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("the role issuer did not deny the former iori-proxy binding for %s: %v", name, err)
		}
	}
	return roles
}

func checkNativeDatabaseBindingReadbacks(t *testing.T, bao baoClient, credentials *BaoDatabaseBindingCredentials, dataPath string) {
	t.Helper()
	entry := credentials.plan.pin.Enrollment.Enrollment
	for _, route := range credentials.plan.readRoutes() {
		read, err := credentials.ReadCredential(t.Context(), entry, route.path)
		if err != nil || read.Path != route.path || read.Vault != route.vault || read.Token == "" {
			t.Fatalf("could not issue readback credential for %s: %v", route.path, err)
		}
		fullPath := route.vault.Namespace + "/" + route.path
		if err := bao.call(t.Context(), http.MethodGet, fullPath, read.Token, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := bao.call(t.Context(), http.MethodGet, fullPath, read.Token, nil, nil); err == nil {
			t.Fatal("native readback token was accepted twice")
		}
	}
	names, err := dbordereffect.DatabaseEnrollmentNames(entry.Read.Scope, credentials.plan.pin.Generation)
	if err != nil {
		t.Fatal(err)
	}
	source := dataPath[strings.LastIndex(dataPath, "/")+1:]
	foreign := entry
	foreign.Role, err = names.OrderName(source)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Policy = foreign.Role
	if credential, err := credentials.Credential(t.Context(), foreign); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" {
		t.Fatal("metadata provider authorized a write enrollment")
	}
	for _, path := range []string{dataPath, entry.Read.Path, credentials.plan.issue.path} {
		if credential, err := credentials.ReadCredential(t.Context(), entry, path); !errors.Is(err, dborderowner.ErrUnavailable) || credential.Token != "" {
			t.Fatal("metadata readback credential included an unapproved path")
		}
	}
}

func checkNativeDatabaseBindingIssue(t *testing.T, bao baoClient, credentials *BaoDatabaseBindingCredentials) {
	t.Helper()
	entry := credentials.plan.pin.Enrollment.Enrollment
	issuer, err := credentials.Credential(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{entry.Read.Path, databaseBindingPolicyPath + entry.Policy, databaseBindingTokenRolePath + entry.Role} {
		if err := bao.call(t.Context(), http.MethodGet, issuer.Vault.Namespace+"/"+path, issuer.Token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("metadata issuing token reached a readback endpoint: %v", err)
		}
	}
	exact := map[string]any{"policies": entry.Policy, "ttl": "5s", "type": "service", "num_uses": "1",
		"renewable": "false", "no_default_policy": "true"}
	create := func(path string, payload map[string]any, result any) int {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bao.origin+"/v1/"+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Vault-Namespace", issuer.Vault.Namespace)
		request.Header.Set("X-Vault-Token", issuer.Token)
		response, err := bao.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if result != nil && json.NewDecoder(response.Body).Decode(result) != nil {
			t.Fatal("metadata creation did not return a native JSON object")
		}
		return response.StatusCode
	}
	for _, change := range []struct {
		key   string
		value any
	}{
		{"policies", entry.Policy + ",root"},
		{"ttl", "6s"}, {"type", "batch"}, {"num_uses", "0"}, {"renewable", true}, {"renewable", "true"},
		{"no_default_policy", false}, {"no_default_policy", "false"},
		{"period", "5s"}, {"entity_alias", "fixture"}, {"explicit_max_ttl", "5s"},
		{"meta", map[string]string{"unexpected": "value"}},
	} {
		body := maps.Clone(exact)
		body[change.key] = change.value
		if status := create(issuer.Path, body, nil); status != http.StatusForbidden {
			t.Fatalf("metadata issuance accepted changed parameter %s: HTTP %d", change.key, status)
		}
	}
	for _, path := range []string{"auth/token/create", issuer.Path + "-other"} {
		if status := create(path, exact, nil); status != http.StatusForbidden {
			t.Fatalf("metadata issuing token reached an alternate role: HTTP %d", status)
		}
	}
	var reply struct {
		Warnings []string `json:"warnings"`
		Auth     struct {
			Token            string   `json:"client_token"`
			EntityID         *string  `json:"entity_id"`
			Policies         []string `json:"policies"`
			TokenPolicies    []string `json:"token_policies"`
			IdentityPolicies []string `json:"identity_policies"`
			Type             string   `json:"token_type"`
			TTL              int      `json:"lease_duration"`
			Uses             int      `json:"num_uses"`
			Orphan           bool     `json:"orphan"`
			Renewable        bool     `json:"renewable"`
		} `json:"auth"`
	}
	status := create(issuer.Path, exact, &reply)
	auth := reply.Auth
	if status != http.StatusOK || len(reply.Warnings) != 0 || auth.Token == "" || auth.EntityID == nil || *auth.EntityID != "" ||
		!slices.Equal(auth.Policies, []string{entry.Policy}) || !slices.Equal(auth.TokenPolicies, []string{entry.Policy}) ||
		len(auth.IdentityPolicies) != 0 || auth.Type != "service" || auth.TTL != 5 || auth.Uses != 1 || !auth.Orphan || auth.Renewable {
		t.Fatalf("native token creation did not return a bounded entity-free metadata child: HTTP %d", status)
	}
	dataPath := strings.Replace(entry.Read.Path, "/subkeys/", "/data/", 1)
	if err := bao.call(t.Context(), http.MethodGet, issuer.Vault.Namespace+"/"+dataPath, auth.Token, nil, nil); err == nil {
		t.Fatal("the metadata child read KV data")
	}
}

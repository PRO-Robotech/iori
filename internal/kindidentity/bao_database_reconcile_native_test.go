// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoNativeDatabaseNamespaceDelegation(t *testing.T) {
	bao, root := startDatabaseEnrollmentBao(t)
	ctx := t.Context()
	const parent = "iori-databases"
	const child = "iori-db-fixture"
	const base = parent + "/"
	const scope = base + child + "/"
	const policy = "database-fixture-controller"
	write := func(token, path string, data any, result any) {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, token, body, result); err != nil {
			t.Fatal(err)
		}
	}
	write(root, "sys/namespaces/"+parent, map[string]string{}, nil)
	write(root, "sys/namespaces/unrelated", map[string]string{}, nil)
	write(root, base+"sys/policies/acl/"+policy, map[string]string{"policy": `
path "sys/namespaces/+" { capabilities = ["create", "read", "update", "sudo"] }
path "+/sys/mounts" { capabilities = ["read", "sudo"] }
path "+/sys/mounts/iori-kv" { capabilities = ["create", "update", "sudo"] }
path "+/iori-kv/config" { capabilities = ["read", "update"] }
`}, nil)
	var login struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	write(root, base+"auth/token/create", map[string]any{
		"policies": []string{policy}, "type": "batch", "no_default_policy": true, "ttl": "60s",
	}, &login)
	if login.Auth.Token == "" {
		t.Fatal("missing fixture controller token")
	}
	token := login.Auth.Token
	write(token, base+"sys/namespaces/"+child, map[string]any{"custom_metadata": map[string]string{"fixture": "scope"}}, nil)
	namespace, err := bao.readDatabaseEnrollmentRecord(ctx, token, base+"sys/namespaces/"+child)
	if err != nil || namespace["path"] != scope {
		t.Fatalf("delegated namespace read returned path %v: %v", namespace["path"], err)
	}
	write(token, scope+"sys/mounts/iori-kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	mounts, err := bao.readDatabaseEnrollmentRecord(ctx, token, scope+"sys/mounts")
	if err != nil || mounts["iori-kv/"] == nil {
		t.Fatalf("delegated mount read failed: %v", err)
	}
	if err := bao.call(ctx, http.MethodPost, scope+"sys/mounts/other", token, []byte(`{"type":"kv"}`), nil); err == nil {
		t.Fatal("delegated token mounted a foreign secrets engine")
	}
	for _, path := range []string{"sys/namespaces/unrelated", "unrelated/sys/mounts", "sys/mounts", scope + "iori-kv/data/customer"} {
		if err := bao.call(ctx, http.MethodGet, path, token, nil, nil); err == nil {
			t.Fatalf("delegated token read %s", path)
		}
	}
}

func TestOpenBaoNativeDatabaseKubernetesReconcile(t *testing.T) {
	bao, root, tlsCA := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace
	namespaced := parent + "/"
	write := func(path string, data any) {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	anchors, issuerID := nativeDatabaseEnrollmentCA(t, bao, root)
	desired := DatabaseEnrollmentDesired{Scope: dborderowner.Scope{InstallationID: "fixture", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}, Generation: uuid.NewString()}
	names, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []struct {
		suffix string
		public *string
	}{
		{"", &desired.Certificates.Provisioner}, {"-auth", &desired.Certificates.AuthMountRead},
		{"-role", &desired.Certificates.RoleRead}, {"-policy", &desired.Certificates.PolicyRead},
		{"-lookup", &desired.Certificates.AccessorLookup}, {"-binding", &desired.Certificates.BindingMountRead},
	} {
		*role.public, _ = nativeDatabaseEnrollmentCertificate(t, bao, root, issuerID, names.Provisioner+role.suffix)
	}
	controllerCert, controllerKey := nativeDatabaseEnrollmentCertificate(t, bao, root, issuerID, "iori-controller")
	controller := tls.Certificate{Certificate: [][]byte{decodeKindPKIPEM(controllerCert, "CERTIFICATE")}, PrivateKey: controllerKey}
	delegation, err := PlanDatabaseEnrollmentDelegation(desired, anchors)
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	for _, role := range []DatabaseEnrollmentKubernetesRole{delegation.Reader, delegation.Writer, issuers.policy, issuers.binding} {
		tokens[role.Audience] = databaseEnrollmentFixtureJWT(t, role.Audience)
	}
	readerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	readerJWT := databaseOfferFixtureJWT(t, readerKey, time.Now(), databaseOfferReaderIdentity(), DatabaseEnrollmentObserverAudience, nil)
	tokens[DatabaseEnrollmentObserverAudience] = readerJWT
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseEnrollmentTokenReview(t, tokens, reviewer, reviews))
	defer kube.Close()

	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}
	// Before any child exists the platform can verify both issuers with
	// their own projected credentials. No tenant assignment is available.
	platform := databasePlatformCredentials{
		policyIssuer: tokens[issuers.policy.Audience], roleIssuer: tokens[issuers.binding.Audience],
		expiresAt: time.Now().Add(10 * time.Second),
	}
	if err := bao.verifyDatabasePlatformEnrollment(ctx, platform); err != nil {
		t.Fatalf("platform could not verify parent enrollment before the first order: %v", err)
	}
	if n := reviews.Swap(0); n != 2 {
		t.Fatalf("expected one TokenReview for each parent issuer, got %d", n)
	}
	if found, err := bao.readDatabaseEnrollmentRecord(ctx, root, databaseEnrollmentNamespacePath(names.Namespace)); err != nil || found != nil {
		t.Fatalf("the readiness audit must leave the child namespace absent: %v", err)
	}
	write(namespaced+"sys/namespaces/iori-db-foreign", map[string]string{})

	dangling := desired
	dangling.Scope.Address.EnvironmentID = "ien-00000000000000002"
	danglingPlan, err := PlanDatabaseEnrollmentDelegation(dangling, anchors)
	if err != nil {
		t.Fatal(err)
	}
	const alternateRole = databaseEnrollmentRoleNamePrefix + "10000000000000000000000000000000-r"
	write(databaseEnrollmentAuthPrefix+"/role/"+alternateRole,
		databaseEnrollmentKubernetesParameters(danglingPlan.Reader.Name, "iori://kind/"+alternateRole))

	substituted := desired
	substituted.Scope.Address.EnvironmentID = "ien-00000000000000003"
	substitutedPlan, err := PlanDatabaseEnrollmentDelegation(substituted, anchors)
	if err != nil {
		t.Fatal(err)
	}
	write(substitutedPlan.Reader.PolicyPath, map[string]any{
		"policy": `path "sys/health" { capabilities = ["read"] }`, "cas": "-1", "cas_required": true,
	})

	if err := bao.call(ctx, http.MethodPost, "auth/token/revoke-self", root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodGet, "sys/mounts", root, nil, nil); err == nil {
		t.Fatal("fixture root token remained active")
	}

	confirmations := 0
	rejectFinal := false
	config := DatabaseEnrollmentReconcileConfig{
		OpenBaoOrigin: bao.origin, TLSCA: tlsCA, Anchors: anchors,
		Confirm: func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
			confirmations++
			now := time.Now()
			wal := uint64(4)
			if rejectFinal && confirmations > 1 {
				wal++
			}
			return DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: generation, AssignmentID: "fixture-assignment",
				AssignmentGeneration: 11, AssignmentRevision: 2, WALGeneration: wal, ObservedAt: now, ValidUntil: now.Add(10 * time.Second)}, nil
		},
		KubernetesJWT: func(ctx context.Context, role, audience string, _ DatabaseEnrollmentConfirmation) (string, time.Time, error) {
			if audience != "iori://kind/"+role || tokens[audience] == "" {
				return "", time.Time{}, errors.New("unexpected enrollment audience in fixture")
			}
			return tokens[audience], time.Now().Add(10 * time.Second), ctx.Err()
		},
	}
	if err := IssueBaoDatabaseEnrollmentDelegation(ctx, config, desired); err != nil || confirmations != 8 || reviews.Load() != 2 {
		t.Fatalf("initial delegation: confirmations=%d, TokenReviews=%d, err=%v", confirmations, reviews.Load(), err)
	}
	confirmations = 0
	if err := IssueBaoDatabaseEnrollmentDelegation(ctx, config, desired); err != nil || confirmations != 2 || reviews.Load() != 4 {
		t.Fatalf("delegation retry: confirmations=%d, TokenReviews=%d, err=%v", confirmations, reviews.Load(), err)
	}
	confirmations = 0
	first, err := ReconcileBaoDatabaseEnrollment(ctx, config, desired)
	if err != nil || len(first.Identities) != 6 || first.Namespace != names.Namespace || reviews.Load() != 6 || confirmations < 20 {
		t.Fatalf("first enrollment failed: %+v, confirmations=%d, TokenReviews=%d, err=%v", first, confirmations, reviews.Load(), err)
	}
	confirmations = 0
	second, err := ReconcileBaoDatabaseEnrollment(ctx, config, desired)
	if err != nil || !reflect.DeepEqual(first, second) || confirmations != 2 || reviews.Load() != 8 {
		t.Fatalf("repeat did not recover the same enrollment: confirmations=%d, TokenReviews=%d, err=%v", confirmations, reviews.Load(), err)
	}
	t.Run("independent assignment controller", func(t *testing.T) {
		apiJWT := databaseOfferFixtureJWT(t, readerKey, time.Now(), databaseOfferReaderIdentity(), kubernetesIssuer, nil)
		checkNativeEnrollmentObserver(t, bao, first, anchors, controller, tlsCA, apiJWT, readerJWT)
	})
	confirmations, rejectFinal = 0, true
	if receipt, err := ReconcileBaoDatabaseEnrollment(ctx, config, desired); err == nil || receipt.Version != 0 {
		t.Fatalf("changed final WAL was published: %+v, %v", receipt, err)
	}

	confirmations, rejectFinal = 0, false
	for _, denied := range []struct {
		desired DatabaseEnrollmentDesired
		problem string
	}{
		{dangling, "policy already has a role binding"},
		{substituted, "policy does not match"},
	} {
		if err := IssueBaoDatabaseEnrollmentDelegation(ctx, config, denied.desired); err == nil || !strings.Contains(err.Error(), denied.problem) {
			t.Fatalf("unexpected delegation admission for %s: %v", denied.desired.Scope.Address.EnvironmentID, err)
		}
	}
	unconfirmed := desired
	unconfirmed.Scope.Address.EnvironmentID = "ien-00000000000000004"
	unconfirmedPlan, err := PlanDatabaseEnrollmentDelegation(unconfirmed, anchors)
	if err != nil {
		t.Fatal(err)
	}
	confirmations, rejectFinal = 0, true
	if err := IssueBaoDatabaseEnrollmentDelegation(ctx, config, unconfirmed); err == nil || !strings.Contains(err.Error(), "WAL generation changed") {
		t.Fatalf("delegated after mutation authorization changed: %v", err)
	}
	confirmations, rejectFinal = 0, false
	checkDatabaseEnrollmentIssuerPermissions(t, bao, config, issuers, delegation, danglingPlan, unconfirmedPlan)

	// Check directly against OpenBao with the real, delegated Kubernetes sessions.
	readToken, _, err := bao.loginDatabaseEnrollment(ctx, config.KubernetesJWT, DatabaseEnrollmentConfirmation{}, delegation.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeToken, _, err := bao.loginDatabaseEnrollment(ctx, config.KubernetesJWT, DatabaseEnrollmentConfirmation{}, delegation.Writer)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		namespaced + "sys/namespaces/iori-db-foreign", namespaced + "iori-db-foreign/sys/mounts",
		names.Namespace + "/" + databasePrimaryMount + "/data/customer", "sys/mounts",
		"pki-" + kindD5BindingClientCA + "/issuer/default",
	} {
		if err := bao.call(ctx, http.MethodGet, path, readToken, nil, nil); err == nil {
			t.Fatalf("database enrollment reader accessed %s", path)
		}
	}
	for _, denied := range []struct{ path, data string }{
		{namespaced + "sys/namespaces/iori-db-foreign", `{"custom_metadata":{"unexpected":"authority"}}`},
		{names.Namespace + "/sys/policies/acl/" + names.Provisioner, `{"policy":"path \"*\" { capabilities = [\"read\"] }","cas":"-1","cas_required":true}`},
		{names.Namespace + "/identity/entity/name/" + names.Provisioner, `{"metadata":{},"disabled":false,"policies":["default"]}`},
		{names.Namespace + "/auth/token/create", `{"policies":["root"]}`},
		{names.Namespace + "/" + databasePrimaryMount + "/data/customer", `{"options":{"cas":0},"data":{"unexpected":"authority"}}`},
	} {
		err := bao.call(ctx, http.MethodPost, denied.path, writeToken, []byte(denied.data), nil)
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("OpenBao did not deny the unauthorized writer request to %s: %v", denied.path, err)
		}
	}
}

const fixtureControllerUID = "b79726fa-5526-4e33-ab53-3e4af84f6192"

func databaseEnrollmentFixtureJWT(t *testing.T, audience string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	auditor := FoundationAuditor()
	raw, err := json.Marshal(map[string]any{
		"iss": "https://fixture.kubernetes", "sub": "system:serviceaccount:" + auditor.Namespace + ":" + auditor.ServiceAccount,
		"aud": []string{audience}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      auditor.Namespace,
			"serviceaccount": map[string]string{"name": auditor.ServiceAccount, "uid": fixtureControllerUID},
			"pod":            map[string]string{"name": "platform-controller-1", "uid": "a493135b-7740-4ad1-8309-3db7dc4af61c"},
		},
	})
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

func databaseEnrollmentTokenReview(t *testing.T, tokens map[string]string, reviewer string, reviews *atomic.Int64) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var review struct {
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer "+reviewer || json.NewDecoder(r.Body).Decode(&review) != nil ||
			len(review.Spec.Audiences) != 1 || tokens[review.Spec.Audiences[0]] == "" || review.Spec.Token != tokens[review.Spec.Audiences[0]] {
			t.Error("unexpected native Kubernetes TokenReview")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		auditor, uid := FoundationAuditor(), fixtureControllerUID
		if review.Spec.Audiences[0] == DatabaseEnrollmentObserverAudience {
			auditor, uid = databaseOfferReaderIdentity(), databaseTokenTestSAUID
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
			"status": map[string]any{"authenticated": true, "audiences": review.Spec.Audiences, "user": map[string]string{
				"username": "system:serviceaccount:" + auditor.Namespace + ":" + auditor.ServiceAccount, "uid": uid,
			}},
		})
	}
}

func checkDatabaseEnrollmentIssuerPermissions(t *testing.T, bao baoClient, config DatabaseEnrollmentReconcileConfig,
	issuers databaseEnrollmentIssuers, active, dangling, unconfirmed DatabaseEnrollmentDelegation,
) {
	t.Helper()
	ctx := t.Context()
	policy, _, err := bao.loginDatabaseEnrollment(ctx, config.KubernetesJWT, DatabaseEnrollmentConfirmation{}, issuers.policy)
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := bao.loginDatabaseEnrollment(ctx, config.KubernetesJWT, DatabaseEnrollmentConfirmation{}, issuers.binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, untouched := range []DatabaseEnrollmentKubernetesRole{dangling.Reader, dangling.Writer, unconfirmed.Reader, unconfirmed.Writer} {
		if got, err := bao.readDatabaseEnrollmentRecord(ctx, binding, untouched.PolicyPath); err != nil || got != nil {
			t.Fatalf("invalid delegation left a usable ACL in OpenBao: %v", err)
		}
		if got, err := bao.readDatabaseEnrollmentRecord(ctx, policy, untouched.RolePath); err != nil || got != nil {
			t.Fatalf("invalid delegation left a direct role in OpenBao: %v", err)
		}
	}
	const managedUnusedName = databaseEnrollmentRoleNamePrefix + "20000000000000000000000000000000-r"
	rolePath := databaseEnrollmentAuthPrefix + "/role/" + managedUnusedName
	policyPath := databaseEnrollmentPolicyPrefix + managedUnusedName
	denied := func(method, path, token string, body []byte) {
		t.Helper()
		err := bao.call(ctx, method, path, token, body, nil)
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("OpenBao allowed or did not authorize an issuer operation for %s: %v", path, err)
		}
	}
	denied(http.MethodPost, active.Reader.PolicyPath, binding, active.Reader.PolicyBody)
	denied(http.MethodPost, rolePath, policy, active.Reader.RoleBody)
	denied(http.MethodDelete, active.Reader.PolicyPath, policy, nil)
	denied(http.MethodDelete, active.Reader.RolePath, binding, nil)
	denied(http.MethodPost, active.Reader.RolePath, binding, active.Reader.RoleBody)
	denied(http.MethodPost, policyPath, policy, []byte(`{"policy":"path \"sys/health\" { capabilities = [\"read\"] }","cas":"0","cas_required":true}`))
	denied(http.MethodPost, databaseEnrollmentPolicyPrefix+"unmanaged", policy, active.Reader.PolicyBody)
	denied(http.MethodPost, databaseEnrollmentAuthPrefix+"/role/unmanaged", binding, active.Reader.RoleBody)
	for _, field := range []struct{ name, value string }{
		{"bound_service_account_names", "other-controller"},
		{"token_policies", managedUnusedName + ",root"},
		{"token_ttl", "1h"},
		{"token_no_default_policy", "false"},
		{"audience", issuers.binding.Audience},
	} {
		parameters := databaseEnrollmentKubernetesParameters(managedUnusedName, "iori://kind/"+managedUnusedName)
		parameters[field.name] = field.value
		body, err := json.Marshal(parameters)
		if err != nil {
			t.Fatal(err)
		}
		denied(http.MethodPost, rolePath, binding, body)
	}
	if err := bao.call(ctx, http.MethodPost, active.Reader.PolicyPath, policy, active.Reader.PolicyBody, nil); err == nil {
		t.Fatal("an issuer overwrote its existing immutable ACL")
	}
	for _, token := range []string{policy, binding} {
		denied(http.MethodGet, "sys/mounts", token, nil)
		denied(http.MethodGet, "pki-"+kindD5BindingClientCA+"/issuer/default", token, nil)
		denied(http.MethodPost, dbordereffect.DatabaseEnrollmentParentNamespace+"/auth/token/create", token, []byte(`{}`))
		denied(http.MethodPost, dbordereffect.DatabaseEnrollmentParentNamespace+"/sys/namespaces/iori-db-foreign", token, []byte(`{}`))
	}
}

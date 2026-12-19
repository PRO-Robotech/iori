// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestOpenBaoNativeDatabaseOfferReader(t *testing.T) {
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	dir := t.TempDir()
	cfg := DatabaseOfferReadConfig{
		OpenBaoOrigin: bao.origin, OpenBaoCAFile: filepath.Join(dir, "ca.crt"),
		KubernetesTokenFile: filepath.Join(dir, "api-token"), OfferTokenFile: filepath.Join(dir, "offer-token"),
		PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID,
	}
	writeDatabaseTokenFixture(t, cfg.OpenBaoCAFile, string(ca))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	identity := databaseOfferReaderIdentity()
	foreign := FoundationAuditor()
	now := time.Now()
	offerJWT := databaseOfferFixtureJWT(t, key, now, identity, DatabaseOfferReaderAudience, nil)
	apiJWT := databaseOfferFixtureJWT(t, key, now, identity, kubernetesIssuer, nil)
	foreignJWT := databaseOfferFixtureJWT(t, key, now, foreign, DatabaseOfferReaderAudience, nil)
	otherAudienceJWT := databaseOfferFixtureJWT(t, key, now, identity, "iori://kind/unrelated", nil)
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	writeDatabaseTokenFixture(t, cfg.KubernetesTokenFile, apiJWT)
	writeDatabaseTokenFixture(t, cfg.OfferTokenFile, offerJWT)
	var reviews atomic.Int64
	reviewable := map[string]struct {
		audience string
		role     FoundationRole
	}{
		offerJWT:         {DatabaseOfferReaderAudience, identity},
		foreignJWT:       {DatabaseOfferReaderAudience, foreign},
		apiJWT:           {kubernetesIssuer, identity},
		otherAudienceJWT: {"iori://kind/unrelated", identity},
	}
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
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
		status := map[string]any{"authenticated": false}
		if entry, exists := reviewable[review.Spec.Token]; exists && review.Spec.Audiences[0] == entry.audience {
			status = map[string]any{"authenticated": true, "audiences": []string{entry.audience}, "user": map[string]string{
				"username": "system:serviceaccount:" + entry.role.Namespace + ":" + entry.role.ServiceAccount,
				"uid":      databaseTokenTestSAUID,
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "status": status})
	}))
	defer kube.Close()
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host":    kube.URL,
		"kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckBaoDatabaseOffer(ctx, cfg); err == nil {
		t.Fatal("production reader accepted a non-installed OpenBao origin")
	}
	if until, err := checkBaoDatabaseOffer(ctx, cfg); err != nil || !time.Now().Before(until) || reviews.Load() != 1 {
		t.Fatalf("offer reader could not verify both authorities before enrollment: until=%v reviews=%d err=%v", until, reviews.Load(), err)
	}
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	const child = parent + "iori-db-fixture/"
	write := func(path, body string) {
		t.Helper()
		if err := bao.call(ctx, http.MethodPost, path, root, []byte(body), nil); err != nil {
			t.Fatal(err)
		}
	}
	write(parent+"sys/namespaces/iori-db-fixture", `{}`)
	write(child+"sys/mounts/iori-kv", `{"type":"kv","options":{"version":"2"}}`)
	write(child+"iori-kv/data/customer", `{"data":{"fixture":true}}`)
	for _, denied := range []struct {
		role, jwt string
	}{
		{DatabaseOfferReaderRole, foreignJWT},
		{DatabaseOfferReaderRole, otherAudienceJWT},
		{DatabaseOfferReaderRole, apiJWT},
		{DatabaseEnrollmentPolicyIssuerRole, offerJWT},
		{DatabaseEnrollmentRoleIssuerRole, offerJWT},
	} {
		body, err := json.Marshal(map[string]string{"role": denied.role, "jwt": denied.jwt})
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/login", "", body, nil); err == nil {
			t.Fatalf("OpenBao accepted a foreign reader credential for %s", denied.role)
		}
	}
	token, expiry, err := bao.loginDatabaseOfferReader(ctx, offerJWT, databaseTokenTestSAUID)
	if err != nil || !time.Now().Before(expiry) || expiry.After(time.Now().Add(databaseOfferReaderTTL)) {
		t.Fatalf("OpenBao did not issue the expected short batch session: %v", err)
	}
	for _, denied := range []struct {
		method, path, body string
	}{
		{"LIST", databaseEnrollmentAuthPrefix + "/role", ""},
		{"LIST", parent + "sys/policies/acl", ""},
		{http.MethodGet, parent + "sys/namespaces/iori-db-fixture", ""},
		{http.MethodGet, child + "iori-kv/data/customer", ""},
		{http.MethodGet, "sys/mounts", ""},
		{http.MethodGet, parent + "auth/token/lookup-self", ""},
		{http.MethodPost, databaseEnrollmentAuthPrefix + "/role/" + DatabaseOfferReaderRole, `{"audience":"foreign"}`},
		{http.MethodPost, databaseEnrollmentPolicyPrefix + DatabaseOfferReaderRole, `{"policy":"path \"*\" { capabilities = [\"read\"] }"}`},
		{http.MethodDelete, databaseEnrollmentAuthPrefix + "/role/" + DatabaseEnrollmentRoleIssuerRole, ""},
		{http.MethodPost, parent + "auth/token/create", `{}`},
	} {
		err := bao.call(ctx, denied.method, denied.path, token, []byte(denied.body), nil)
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("reader request %s %s did not return HTTP 403: %v", denied.method, denied.path, err)
		}
	}
	for _, mismatch := range []struct {
		name   string
		aud    string
		change func(map[string]any)
	}{
		{"wrong pod", DatabaseOfferReaderAudience, func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["pod"].(map[string]string)["name"] = "other-controller"
		}},
		{"wrong pod UID", DatabaseOfferReaderAudience, func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["pod"].(map[string]string)["uid"] = databaseTokenTestSAUID
		}},
		{"wrong service account UID", DatabaseOfferReaderAudience, func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = databaseTokenTestPodUID
		}},
		{"API audience", kubernetesIssuer, nil},
		{"multiple audiences", DatabaseOfferReaderAudience, func(claims map[string]any) {
			claims["aud"] = []string{DatabaseOfferReaderAudience, kubernetesIssuer}
		}},
		{"expired projection", DatabaseOfferReaderAudience, func(claims map[string]any) { claims["exp"] = now.Add(-time.Second).Unix() }},
	} {
		t.Run(mismatch.name, func(t *testing.T) {
			before := reviews.Load()
			writeDatabaseTokenFixture(t, cfg.OfferTokenFile, databaseOfferFixtureJWT(t, key, now, identity, mismatch.aud, mismatch.change))
			if until, err := checkBaoDatabaseOffer(ctx, cfg); err == nil || !until.IsZero() || reviews.Load() != before {
				t.Fatalf("foreign projection reached token review or returned readiness: until=%v err=%v", until, err)
			}
		})
	}
}

func TestDatabaseOfferReaderRejectsUnexpectedLoginAuthority(t *testing.T) {
	for _, scenario := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"valid", nil},
		{"service token", func(auth map[string]any) { auth["token_type"] = "service" }},
		{"accessor", func(auth map[string]any) { auth["accessor"] = "token-accessor" }},
		{"missing accessor", func(auth map[string]any) { delete(auth, "accessor") }},
		{"not orphan", func(auth map[string]any) { auth["orphan"] = false }},
		{"renewable", func(auth map[string]any) { auth["renewable"] = true }},
		{"expired", func(auth map[string]any) { auth["lease_duration"] = 0 }},
		{"excess duration", func(auth map[string]any) { auth["lease_duration"] = databaseOfferReaderTTLSeconds + 1 }},
		{"foreign role", func(auth map[string]any) {
			auth["metadata"].(map[string]string)["role"] = DatabaseEnrollmentPolicyIssuerRole
		}},
		{"foreign service account", func(auth map[string]any) { auth["metadata"].(map[string]string)["service_account_name"] = "foreign" }},
		{"foreign service account UID", func(auth map[string]any) {
			auth["metadata"].(map[string]string)["service_account_uid"] = databaseTokenTestPodUID
		}},
		{"extra policy", func(auth map[string]any) { auth["policies"] = []string{DatabaseOfferReaderRole, "default"} }},
		{"identity policy", func(auth map[string]any) { auth["identity_policies"] = []string{"default"} }},
		{"external policy", func(auth map[string]any) {
			auth["external_namespace_policies"] = map[string][]string{"foreign": {"default"}}
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			identity := databaseOfferReaderIdentity()
			auth := map[string]any{
				"client_token": "hvb.fixture", "accessor": "", "entity_id": fixtureControllerUID, "token_type": FoundationTokenType,
				"orphan": true, "renewable": false, "lease_duration": databaseOfferReaderTTLSeconds, "num_uses": 0,
				"policies": []string{identity.Name}, "token_policies": []string{identity.Name}, "metadata": map[string]string{
					"role": identity.Name, "service_account_name": identity.ServiceAccount,
					"service_account_namespace": identity.Namespace, "service_account_uid": databaseTokenTestSAUID,
				},
			}
			if scenario.edit != nil {
				scenario.edit(auth)
			}
			payload, err := json.Marshal(map[string]any{"auth": auth})
			if err != nil {
				t.Fatal(err)
			}
			token, ttl, ok := decodeDatabaseOfferReaderLogin(payload, databaseTokenTestSAUID)
			if scenario.edit == nil {
				if !ok || token == "" || ttl != databaseOfferReaderTTL {
					t.Fatalf("valid batch response was rejected: ok=%v ttl=%v", ok, ttl)
				}
			} else if token != "" || ttl != 0 || ok {
				t.Fatalf("unconfirmed authority was returned: ok=%v ttl=%v", ok, ttl)
			}
		})
	}
}

func databaseOfferFixtureJWT(t *testing.T, key *rsa.PrivateKey, now time.Time, role FoundationRole, audience string, change func(map[string]any)) string {
	t.Helper()
	fixture := databaseTokenTestJWT(t, now, audience, func(claims map[string]any) {
		claims["sub"] = "system:serviceaccount:" + role.Namespace + ":" + role.ServiceAccount
		native := claims["kubernetes.io"].(map[string]any)
		native["namespace"] = role.Namespace
		native["serviceaccount"].(map[string]string)["name"] = role.ServiceAccount
		if change != nil {
			change(claims)
		}
	})
	_, encoded, _ := strings.Cut(fixture, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encoded
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

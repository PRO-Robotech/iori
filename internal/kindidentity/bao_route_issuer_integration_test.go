// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// Exercise real namespaced Kubernetes Auth and ACL evaluation on the pinned
// OpenBao daemon. Only its Kubernetes TokenReview endpoint is a test server.
func checkNativeManagedIssuer(t *testing.T, ctx context.Context, bao baoClient, bootstrap string, root *x509.Certificate) {
	t.Helper()
	const suffix = "prt-envoy.svc.cluster.local"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	reader, writer := managedHTTPSIssuerIdentity(ManagedHTTPSIssuerReaderRole), managedHTTPSIssuerIdentity(ManagedHTTPSIssuerOwnerRole)
	credentials := map[string]databaseDataProbeReviewCredential{}
	dir := t.TempDir()
	for _, identity := range []FoundationRole{reader, writer} {
		jwt := databaseOfferFixtureJWT(t, key, now, identity, identity.Audience(), nil)
		credentials[identity.Audience()] = databaseDataProbeReviewCredential{jwt: jwt, role: identity, uid: databaseTokenTestSAUID}
		if err := os.WriteFile(filepath.Join(dir, identity.Name), []byte(jwt), 0600); err != nil {
			t.Fatal(err)
		}
	}
	apiJWT := databaseOfferFixtureJWT(t, key, now, reader, kubernetesIssuer, nil)
	kubeCredential := func(context.Context) (string, error) { return apiJWT, nil }
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, reviews))
	defer kube.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	setup, err := json.Marshal(map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, strings.TrimSuffix(managedHTTPSLogin, "login")+"config", bootstrap, setup, nil); err != nil {
		t.Fatal(err)
	}
	session := func(role FoundationRole) *routeIssuerSession {
		return newRouteIssuerSession(bao, kubeCredential, role.Name, filepath.Join(dir, role.Name))
	}
	owner := &ManagedHTTPSIssuerOwner{reader: session(reader), writer: session(writer), signingRoot: root}
	combined := &routeIssuerSession{bao: bao, login: func(ctx context.Context) (string, time.Time, error) {
		var reply struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		payload, err := json.Marshal(map[string]any{"policies": []string{reader.Name, writer.Name}, "no_default_policy": true, "ttl": "1m", "type": "batch"})
		if err != nil {
			return "", time.Time{}, err
		}
		if err := bao.call(ctx, http.MethodPost, kubeobserve.ManagedHTTPSVaultNamespace+"/auth/token/create", bootstrap, payload, &reply); err != nil {
			return "", time.Time{}, err
		}
		return reply.Auth.ClientToken, time.Now().Add(time.Minute), nil
	}}
	authority, err := owner.verifyRouteIssuerAuthority(ctx, suffix)
	if err != nil {
		t.Fatal(err)
	}
	if reviews.Load() != 1 {
		t.Fatalf("authority read performed %d Kubernetes logins", reviews.Load())
	}
	const ns, sa = "acc0123456789abcdefg", "iori-web-0123456789abcdef0123456789abcdef"
	roles, err := routeIssuerOpenBaoRoles(kubeobserve.ManagedHTTPSIssuerPlan{
		Namespace: ns, ServiceAccount: sa, Name: "bao-" + sa, HostSuffix: suffix, Hostname: sa + "." + suffix,
		SignPath: managedHTTPSRouteSignPrefix + ns + "-" + sa,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		checks := 0
		for range 2 {
			if err := owner.ensureRouteIssuerRole(ctx, role, func(c context.Context) error { checks++; return c.Err() }); err != nil {
				t.Fatalf("ensure scoped role %s: %v", role.path, err)
			}
		}
		// On OpenBao 2.7.3 the writer's required_parameters also apply
		// to GET when a single token has both policies for the same path.
		// Verify this on an existing role that just passed readback.
		if _, err := routeIssuerBaoRequest(ctx, combined, http.MethodGet, role.path, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("expected the combined token to fail readback for %s, got %v", role.path, err)
		}
		if checks != 1 {
			t.Fatal("reconciliation rewrote an existing role")
		}
	}
	if reviews.Load() != 2 {
		t.Fatalf("expected one Kubernetes login per role, got %d", reviews.Load())
	}
	for _, role := range roles {
		if _, err := routeIssuerBaoRequest(ctx, owner.reader, http.MethodPost, role.path, role.parameters); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("expected a read-only token for %s, got %v", role.path, err)
		}
	}

	for _, role := range roles {
		if err := owner.deleteRouteIssuerRole(ctx, role, true, func(c context.Context) error { return c.Err() }); err != nil {
			t.Fatalf("retiring role: %v", err)
		}
		if err := owner.deleteRouteIssuerRole(ctx, role, true, func(context.Context) error { t.Fatal("repeated withdrawal requested another write"); return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagedHTTPSIssuerKubernetesLoginFollowsProjectionRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "projected")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	role := managedHTTPSIssuerIdentity(ManagedHTTPSIssuerReaderRole)
	now := time.Now().Truncate(time.Second)
	base := databaseOfferFixtureJWT(t, key, now, role, kubernetesIssuer, nil)
	expected := databaseOfferFixtureJWT(t, key, now, role, role.Audience(), nil)
	logins := 0
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var login struct{ JWT, Role string }
		if r.Method != http.MethodPost || r.URL.Path != "/v1/"+managedHTTPSLogin || r.Header.Get("X-Vault-Token") != "" ||
			json.NewDecoder(r.Body).Decode(&login) != nil || login.Role != role.Name || login.JWT != expected {
			t.Error("unexpected Kubernetes login")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		logins++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
			"client_token": "hvb.fixture", "accessor": "", "entity_id": databaseTokenTestSAUID, "token_type": FoundationTokenType,
			"orphan": true, "renewable": false, "lease_duration": 60, "num_uses": 0,
			"policies": []string{role.Name}, "token_policies": []string{role.Name}, "metadata": map[string]string{
				"role": role.Name, "service_account_name": role.ServiceAccount,
				"service_account_namespace": role.Namespace, "service_account_uid": databaseTokenTestSAUID,
			},
		}})
	}))
	defer issuer.Close()
	session := newRouteIssuerSession(baoClient{origin: issuer.URL, http: issuer.Client()}, func(context.Context) (string, error) { return base, nil }, role.Name, path)
	project := func(jwt string) {
		t.Helper()
		if err := os.WriteFile(path+".new", []byte(jwt), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	for _, token := range []string{
		base, databaseOfferFixtureJWT(t, key, now, role, managedHTTPSIssuerIdentity(ManagedHTTPSIssuerOwnerRole).Audience(), nil),
		databaseOfferFixtureJWT(t, key, now.Add(-time.Hour), role, role.Audience(), nil),
		databaseOfferFixtureJWT(t, key, now, role, role.Audience(), func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["pod"].(map[string]string)["uid"] = kindPKITestID(7)
		}),
		databaseOfferFixtureJWT(t, key, now, role, role.Audience(), func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = kindPKITestID(7)
		}),
	} {
		project(token)
		if token, _, err := session.authorize(t.Context()); err == nil || token != "" || logins != 0 {
			t.Fatal("unexpected credential reached OpenBao")
		}
	}
	project(expected)
	for range 2 {
		if _, _, err := session.authorize(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if logins != 1 {
		t.Fatal("live credential was not reused")
	}
	expected = databaseOfferFixtureJWT(t, key, now.Add(-time.Second), role, role.Audience(), nil)
	project(expected)
	session.until = now
	if _, _, err := session.authorize(t.Context()); err != nil || logins != 2 {
		t.Fatal("did not reload projected token", err)
	}
}

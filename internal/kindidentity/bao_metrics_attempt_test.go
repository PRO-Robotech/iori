// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func TestMetricsRegistryRequiresExplicitPinnedProfile(t *testing.T) {
	t.Setenv(baoMetricsProfileEnv, "")
	if registry, err := configuredMetricsRegistry(); registry != nil || err != nil {
		t.Fatalf("metrics registry enabled without a profile: %v", err)
	}
	t.Setenv(baoMetricsProfileEnv, "/tmp/replacement.json")
	if registry, err := configuredMetricsRegistry(); registry != nil || !errors.Is(err, errMetricsProfile) {
		t.Fatalf("unexpected profile path accepted: %v", err)
	}
	now := time.Now()
	profile := metricsRegistryFixtureProfile(uuid.NewString(), now.Add(-time.Minute))
	for _, invalid := range []string{
		strings.Replace(profile, platformInstallationID, "another-installation", 1),
		strings.Replace(profile, `"version":1`, `"version":1,"version":1`, 1),
		metricsRegistryFixtureProfile(uuid.NewString(), now.Add(time.Minute)),
		metricsRegistryFixtureProfile("selected-by-openbao", now.Add(-time.Minute)),
	} {
		if registry, err := decodeMetricsRegistry([]byte(invalid), now); registry != nil || !errors.Is(err, errMetricsProfile) {
			t.Fatalf("untrusted registry profile accepted: %v", err)
		}
	}
	registry, err := decodeMetricsRegistry([]byte(profile), now)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := nativecreate.DecodeObject([]byte(registry.policy))
	paths, _ := policy["path"].(map[string]any)
	if err != nil || len(registry.shards) != 64 || len(paths) != len(registry.shards) || len(registry.auditRules()) != 67 {
		t.Fatal("unexpected registry authority")
	}
	for _, shard := range registry.shards {
		rule, _ := paths[shard].(map[string]any)
		capabilities, _ := rule["capabilities"].([]any)
		if len(rule) != 1 || len(capabilities) != 2 || capabilities[0] != "read" || capabilities[1] != "update" {
			t.Fatalf("unexpected rights at %s", shard)
		}
	}
}

func TestOpenBaoNativeMetricsRegistryBootstrapAndAudit(t *testing.T) {
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	registry := metricsRegistryFixture(t)
	auditor := FoundationAuditor()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	credentials := make(map[string]databaseDataProbeReviewCredential)
	for i, role := range []FoundationRole{auditor, registry.role} {
		uid := kindPKITestID(531 + i)
		jwt := databaseOfferFixtureJWT(t, key, time.Now(), role, role.Audience(), func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = uid
		})
		credentials[role.Audience()] = databaseDataProbeReviewCredential{jwt: jwt, role: role, uid: uid}
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, new(atomic.Int64)))
	t.Cleanup(kube.Close)
	ca := certPEMFixture(kube.Certificate().Raw)
	plan, err := installationFoundationPlanWithMetrics(ca, unifiedKindPKIProfile, false, registry)
	if err != nil {
		t.Fatal(err)
	}
	for i := range plan {
		if plan[i].Path == FoundationKubernetesConfigPath {
			plan[i].Data, err = json.Marshal(map[string]any{
				"kubernetes_host": kube.URL, "kubernetes_ca_cert": ca, "token_reviewer_jwt": reviewer,
				"disable_local_ca_jwt": true, "disable_iss_validation": true,
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := bao.configure(ctx, plan, root); err != nil {
		t.Fatal(err)
	}
	if err := registry.initialize(ctx, bao, root); err != nil {
		t.Fatal(err)
	}
	auditJWTCredential := credentials[auditor.Audience()]
	login := "auth/" + FoundationAuthMount + "/login"
	auditToken, until, err := bao.loginKubernetesBatch(ctx, login, auditJWTCredential.jwt, auditJWTCredential.uid, auditor, FoundationTokenTTLSeconds*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	audit := platformKubernetesSession{bao: bao, token: auditToken, until: until}
	if err := registry.audit(ctx, audit); err != nil {
		t.Fatal(err)
	}
	if err := registry.initialize(ctx, bao, root); err == nil {
		t.Fatal("another bootstrap changed the existing generation")
	}
	var proxy struct {
		Auth struct {
			Token string `json:"client_token"`
			Type  string `json:"token_type"`
		}
	}
	if err := bao.writeKindPKI(ctx, root, login, map[string]any{
		"role": registry.role.Name, "jwt": credentials[registry.role.Audience()].jwt,
	}, &proxy); err != nil || proxy.Auth.Token == "" || proxy.Auth.Type != "service" {
		t.Fatalf("metrics Proxy service login: %v", err)
	}
	shard := registry.shards[0]
	metadata := metricsMetadataPath(shard)
	other := metricsRegistryFixture(t)
	for _, test := range []struct{ method, path, token string }{
		{http.MethodGet, metadata, proxy.Auth.Token},
		{http.MethodDelete, shard, proxy.Auth.Token},
		{http.MethodGet, other.shards[0], proxy.Auth.Token},
		{http.MethodGet, shard, auditToken},
		{http.MethodPost, baoMetricsConfig, auditToken},
	} {
		if err := bao.call(ctx, test.method, test.path, test.token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("unexpected ACL on %s %s: %v", test.method, test.path, err)
		}
	}
	entries := fmt.Sprintf(`{"options":{"cas":1},"data":{"entries":{"%s":%d}}}`, strings.Repeat("f", 64), time.Now().Add(8*time.Second).UnixMilli())
	if err := bao.call(ctx, http.MethodPost, shard, proxy.Auth.Token, []byte(entries), nil); err != nil {
		t.Fatal(err)
	}
	if err := registry.audit(ctx, audit); err != nil {
		t.Fatalf("audit of advanced shard: %v", err)
	}
	fenceAt, err := time.Parse(time.RFC3339Nano, registry.metadata["fence_at"])
	if err != nil {
		t.Fatal(err)
	}
	changedFence, err := decodeMetricsRegistry([]byte(metricsRegistryFixtureProfile(registry.metadata["generation"], fenceAt.Add(time.Second))), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := changedFence.audit(ctx, audit); err == nil {
		t.Fatal("same generation was adopted with a different fenceAt")
	}
	if err := other.audit(ctx, audit); err == nil {
		t.Fatal("old registry was adopted into a new generation")
	}
	changed := metricsMetadataPath(registry.shards[len(registry.shards)-1])
	if err := bao.writeKindPKI(ctx, root, changed, map[string]any{
		"metadata_cas": 1, "custom_metadata": registry.metadata,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := registry.audit(ctx, audit); err == nil || !strings.Contains(err.Error(), changed) {
		t.Fatalf("audit accepted an updated metadata revision: %v", err)
	}
	if err := bao.call(ctx, http.MethodDelete, metadata, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := registry.audit(ctx, audit); err == nil {
		t.Fatal("audit accepted the lost shard")
	}
	if _, err := readBaoAudit(ctx, audit, metadata); !errors.Is(err, errBaoAuditNotFound) {
		t.Fatalf("audit repaired the lost shard: %v", err)
	}
}

func metricsRegistryFixture(t *testing.T) *baoMetricsRegistry {
	t.Helper()
	now := time.Now()
	profile := metricsRegistryFixtureProfile(uuid.NewString(), now.Add(-time.Minute))
	registry, err := decodeMetricsRegistry([]byte(profile), now)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func metricsRegistryFixtureProfile(generation string, fence time.Time) string {
	return fmt.Sprintf(`{"version":1,"installationId":%q,"generation":%q,"fenceAt":%q}`,
		platformInstallationID, generation, fence.UTC().Format(time.RFC3339Nano))
}

func certPEMFixture(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

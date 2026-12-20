// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestAuthorizationReceiptBindsVaultClientToExactInstallation(t *testing.T) {
	const prefix = "iori.pro-robotech.io/"
	m := configMetadata{Name: vaultReceiptMap, Namespace: "prt-iori", UID: "tenant-object-uid",
		Labels: map[string]string{prefix + "installation-id": platformInstallationID},
		Annotations: map[string]string{"helm.sh/resource-policy": "keep", prefix + "portal-client-name": vaultPortalClient,
			prefix + "kaname-issuer": platformLoginIssuer, prefix + "kaname-audience": platformLoginOrigin,
			prefix + "portal-oauth-callback": vaultPortalCallback, prefix + "portal-enrollment-purpose": "vault"}}
	cm := publishedConfigMap{Metadata: m, Immutable: true, Data: map[string]string{"attempt": strings.Repeat("d", 32),
		"client-id": readbackClient, "resource-id": "ic-0123456789abcdefg",
		"binding": platformsecrets.OAuthEnrollmentBinding(platformInstallationID, "prt-iori", "iori", vaultReceiptMap, m.UID,
			platformsecrets.OAuthVault, vaultPortalClient, platformLoginIssuer, platformLoginOrigin, vaultPortalCallback)}}
	if !validVaultEnrollment(cm) {
		t.Fatal("complete enrollment was denied")
	}
	for key := range cm.Data {
		bad := cm
		bad.Data = maps.Clone(cm.Data)
		bad.Data[key] += "!"
		if validVaultEnrollment(bad) {
			t.Errorf("invalid %s accepted", key)
		}
	}
	for key := range cm.Metadata.Annotations {
		bad := cm
		bad.Metadata.Annotations = maps.Clone(cm.Metadata.Annotations)
		bad.Metadata.Annotations[key] += "!"
		if validVaultEnrollment(bad) {
			t.Errorf("changed %s accepted", key)
		}
	}
	for _, alter := range []func(*publishedConfigMap){
		func(v *publishedConfigMap) { v.Metadata.UID += "2" },
		func(v *publishedConfigMap) { v.Immutable = false },
		func(v *publishedConfigMap) { v.Metadata.Namespace = "prt-kaname" },
		func(v *publishedConfigMap) { v.Metadata.Labels = nil },
		func(v *publishedConfigMap) { v.Data = maps.Clone(v.Data); v.Data["extra"] = "extra" },
	} {
		bad := cm
		alter(&bad)
		if validVaultEnrollment(bad) {
			t.Error("receipt from another scope or with unknown fields accepted")
		}
	}
}
func TestAuthorizationControllerNeverPublishesExtraData(t *testing.T) {
	raw, err := newProjectionReadbackFixture(t).verify(t.Context())
	if err != nil || !validAuthorizationProfile(string(raw)) {
		t.Fatalf("expected a complete readback: %v", err)
	}
	for _, bad := range []string{"{}", string(raw[:len(raw)-1]) + ",\"extra\":true}", strings.Replace(string(raw), readbackClient, "", 1),
		strings.Replace(string(raw), readbackHuman, readbackWorker, 1), strings.Replace(string(raw), readbackRole, "different", 1),
		strings.Replace(string(raw), "\"subjects\":{}", "\"subjects\":{\"test\":true}", 1)} {
		if validAuthorizationProfile(bad) {
			t.Error("unexpected authorization data accepted")
		}
	}
}

func TestAuthorizationControllerUsesOnlyItsManagementRole(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Vault-Request") != "true" || r.Header.Get("X-Vault-Token") != "scoped-token" ||
			r.Header.Get("Authorization") != "" || r.URL.Path != "/v1/"+platformHumanRolePath {
			t.Error("unexpected OpenBao management request")
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected role request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	session := platformKubernetesSession{bao: baoClient{server.URL, server.Client()}, token: "scoped-token", until: time.Now().Add(time.Minute)}
	read, write := authorizationRoleAccess(session, readbackClient)
	ctx := t.Context()
	if _, err := read(ctx, platformHumanRolePath); !errors.Is(err, errPlatformRoleMissing) {
		t.Fatalf("missing human role classification: %v", err)
	}
	if _, err := read(ctx, "platform-secrets/data/unrelated"); err == nil {
		t.Fatal("a credential read reached the authorization role")
	}
	role, err := platformHumanRole(readbackClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(ctx, platformHumanRolePath, role); err != nil {
		t.Fatal(err)
	}
	if err := write(ctx, platformWorkloadRolePath, role); err == nil {
		t.Fatal("unexpected write to another mount")
	}
	role["token_ttl"] = "60s"
	if err := write(ctx, platformHumanRolePath, role); err == nil || calls.Load() != 2 {
		t.Fatalf("an unapproved JWT role reached OpenBao after %d requests", calls.Load())
	}
}

func TestPlatformAPIAuthorityUsesTheChartEndpoint(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	for _, want := range []string{"10.244.0.1:6443", "10.96.0.1:443", "[fd00::1]:6443"} {
		got, err := platformAPIAuthority("https://" + want)
		if err != nil || got != want {
			t.Fatalf("expected %q, got %q, %v", want, got, err)
		}
	}
	for _, bad := range []string{
		"", "10.244.0.1:6443", "http://10.244.0.1:6443", "https://kubernetes.default.svc:443",
		"https://10.244.0.1", "https://10.244.0.1:0", "https://10.244.0.1:06443",
		"https://user@10.244.0.1:6443", "https://10.244.0.1:6443/api", "https://10.244.0.1:6443?x",
		"https://127.0.0.1:443", "https://[::ffff:10.244.0.1]:443", "https://[fe80::1%eth0]:443",
	} {
		if got, err := platformAPIAuthority(bad); err == nil || got != "" {
			t.Errorf("accepted invalid origin %q", bad)
		}
	}
}

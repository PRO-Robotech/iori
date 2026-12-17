// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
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

func TestAuthorizationControllerAgentCalls(t *testing.T) {
	socket := serveBaoAuditTestAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Request") != "true" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" || r.Host != "localhost" {
			t.Error("unexpected credentials on Agent request")
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path != "/v1/"+platformHumanRolePath || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected role request")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	agent := newAuditAgentClient(socket)
	defer agent.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), apiTimeout)
	defer cancel()
	for _, path := range []string{platformHumanRolePath, platformWorkloadRolePath, "auth/iori-kind/config"} {
		_, err := readBaoAudit(ctx, agent, path)
		if err == nil || errors.Is(err, errPlatformRoleMissing) != (path == platformHumanRolePath) {
			t.Errorf("wrong missing resource classification for %s", path)
		}
	}
	role, err := platformHumanRole(readbackClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := createHumanRole(ctx, agent, platformHumanRolePath, role); err != nil {
		t.Fatal(err)
	}
	if err := createHumanRole(ctx, agent, platformWorkloadRolePath, role); err == nil {
		t.Fatal("unexpected write to another mount")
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

func TestAuthorizationAgentWaitsOnlyForInitialAuthenticatedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		read := authorizationAgentReader(func(_ context.Context, path string) (map[string]any, error) {
			calls++
			if calls <= 3 && path != platformHumanConfigPath {
				t.Fatal("startup attempted a different read")
			}
			switch calls {
			case 1:
				return nil, errBaoAuditUnavailable
			case 3:
				return map[string]any{"ok": true}, nil
			default:
				return nil, errBaoAuditForbidden
			}
		})
		start := time.Now()
		got, err := read(t.Context(), platformHumanConfigPath)
		if err != nil || got["ok"] != true || calls != 3 || time.Since(start) != 2*platformAgentProbePeriod {
			t.Fatalf("unexpected startup: calls=%d, error=%v", calls, err)
		}
		for _, path := range []string{platformHumanRolePath, platformHumanConfigPath} {
			if _, err := read(t.Context(), path); !errors.Is(err, errBaoAuditForbidden) {
				t.Errorf("unexpected result after authentication: %v", err)
			}
		}
		if calls != 5 {
			t.Fatal("authorization retried a denial after startup")
		}
	})
}

func TestAuthorizationAgentFailsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, failure := range []error{errBaoAuditForbidden, errBaoAuditNotFound, errors.New("invalid response")} {
			calls := 0
			read := authorizationAgentReader(func(context.Context, string) (map[string]any, error) {
				calls++
				return nil, failure
			})
			start := time.Now()
			got, err := read(t.Context(), platformHumanConfigPath)
			if got != nil || !errors.Is(err, failure) {
				t.Fatalf("missing failure: %v", err)
			}
			if failure == errBaoAuditForbidden {
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != platformAgentStartup {
					t.Fatalf("unbounded Agent startup: %v", err)
				}
			} else if calls != 1 {
				t.Fatal("malformed or missing config must fail immediately")
			}
		}
	})
}

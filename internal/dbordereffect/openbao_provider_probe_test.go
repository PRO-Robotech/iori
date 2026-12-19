// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestOpenBaoProviderProbeUsesOnlyScopedControlEndpoints(t *testing.T) {
	const mountPath, auditPath = "sys/mounts/infra/binding", "sys/audit-hash/binding-audit"
	const mountToken, auditToken = "hvs.mount-probe-only", "hvs.audit-probe-only"
	const namespaceToken = "hvs.namespace-probe-only"
	expectedHMAC := "hmac-sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		hits int32
	}{
		{"current", 3},
		{"unavailable enrollment", 0},
		{"foreign generation", 0},
		{"stale observation", 0},
		{"standby", 1},
		{"foreign credential path", 1},
		{"mount replaced", 2},
		{"reused credential", 2},
		{"audit epoch changed", 3},
		{"unconfirmed clock", 3},
		{"scoped current", 4},
		{"scoped namespace rebuilt", 4},
		{"scoped generation replaced", 4},
		{"scoped namespace credential reused", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			scoped := strings.HasPrefix(tc.name, "scoped ")
			var namespace, namespacePath string
			mountAccessor := "binding-mount"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				encoder := json.NewEncoder(w)
				if r.URL.RawQuery != "" {
					t.Error("probe sent open-ended native parameters")
				}
				var data map[string]any
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/sys/health":
					if r.Header.Get("X-Vault-Token") != "" || r.Header.Get("X-Vault-Namespace") != "" {
						t.Error("health route received credentials")
					}
					_ = encoder.Encode(map[string]any{"initialized": true, "sealed": false, "standby": tc.name == "standby"})
					return
				case "GET /v1/" + mountPath:
					if r.Header.Get("X-Vault-Token") != mountToken || r.Header.Get("X-Vault-Namespace") != namespace {
						t.Error("mount route received a foreign credential")
					}
					accessor := mountAccessor
					if tc.name == "mount replaced" {
						accessor = "new-mount"
					}
					data = map[string]any{"accessor": accessor, "type": "kv", "local": false, "options": map[string]string{"version": "2"}, "config": map[string]any{}}
				case "GET /v1/" + namespacePath:
					if !scoped || r.Header.Get("X-Vault-Token") != namespaceToken || r.Header.Get("X-Vault-Namespace") != databaseidentity.OpenBaoParentNamespace {
						t.Error("namespace read did not use the exact parent credential")
					}
					id, generation := "owner-fixture", brokerTestUID(99)
					if tc.name == "scoped namespace rebuilt" {
						id = "native-namespace-recreated"
					}
					if tc.name == "scoped generation replaced" {
						generation = brokerTestUID(100)
					}
					data = map[string]any{"id": id, "path": namespace + "/", "locked": false, "tainted": false,
						"custom_metadata": map[string]string{"iori_database_generation": generation}}
				case "POST /v1/" + auditPath:
					var input nativeOpenBaoAuditBody
					err := json.NewDecoder(r.Body).Decode(&input)
					if r.Header.Get("X-Vault-Token") != auditToken || r.Header.Get("X-Vault-Namespace") != "" || err != nil ||
						input.Input != OpenBaoBindingAuditEpochInput(OpenBaoAuditSource{DeviceEpoch: brokerTestUID(78)}) {
						t.Error("audit route did not hash only the expected public test value")
					}
					hash := expectedHMAC
					if tc.name == "audit epoch changed" {
						hash = "hmac-sha256:" + strings.Repeat("b", 64)
					}
					data = map[string]any{"hash": hash}
				default:
					t.Errorf("unexpected native OpenBao request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Header.Get("X-Vault-No-Request-Forwarding") != "true" {
					t.Error("control API request permitted forwarding")
				}
				_ = encoder.Encode(map[string]any{"request_id": brokerTestNativeID, "lease_id": "", "lease_duration": 0,
					"renewable": false, "data": data, "mount_type": "system"})
			}))
			defer server.Close()
			broker, _, _ := brokerConfig(server)
			if scoped {
				broker.Vault.Namespace = openBaoEnvironmentNamespace(broker.Scope)
				mountAccessor = "kv_binding_mount"
				broker.AuditClock.Source.Vault, broker.AuditClock.Source.MountAccessor = broker.Vault, mountAccessor
				namespacePath = openBaoDatabaseNamespacePath(broker.Vault.Namespace)
			}
			namespace = broker.Vault.Namespace
			if tc.name == "unconfirmed clock" {
				broker.AttestAuditClock = func(context.Context, OpenBaoAuditClockQuery) (OpenBaoAuditClockProof, error) {
					return OpenBaoAuditClockProof{}, dborderowner.ErrUnavailable
				}
			}
			issuer := OpenBaoBindingNativeIssuerConfig{Scope: broker.Scope, Audit: broker.AuditClock.Source,
				VaultPathPrefix: broker.VaultPathPrefix, ServerSPKISHA256: broker.ServerSPKISHA256,
				AuditDevicePath: "binding-audit", AuditEpochHMAC: expectedHMAC}
			enrollment := OpenBaoBindingEnrollmentReaderConfig{Scope: broker.Scope, Audit: issuer.Audit, VaultPathPrefix: broker.VaultPathPrefix,
				ServerSPKISHA256: broker.ServerSPKISHA256, Generation: brokerTestUID(99), EnvironmentScoped: scoped}
			checks := OpenBaoProviderProbeAuthorities{
				ConfirmEnrollment: func(_ context.Context, query OpenBaoProviderEnrollmentQuery) (OpenBaoProviderEnrollmentObservation, error) {
					if query.Scope != broker.Scope || query.Class != spec.DatabaseClassPostgresSmall || query.Audit != issuer.Audit ||
						query.VaultPathPrefix != enrollment.VaultPathPrefix || query.Generation != enrollment.Generation {
						t.Error("unbound provisioning observation query")
					}
					if tc.name == "unavailable enrollment" {
						return OpenBaoProviderEnrollmentObservation{}, dborderowner.ErrUnavailable
					}
					if tc.name == "foreign generation" {
						query.Generation = brokerTestUID(100)
					}
					now := time.Now()
					measured := now
					if tc.name == "stale observation" {
						measured = measured.Add(-time.Second)
					}
					return OpenBaoProviderEnrollmentObservation{Query: query, MeasuredAt: measured, ValidUntil: now.Add(time.Second)}, nil
				},
				Credential: func(_ context.Context, _ OpenBaoProviderEnrollmentQuery, path, ns string) (OpenBaoBindingNativeRequestCredential, error) {
					token := mountToken
					if path == auditPath && tc.name != "reused credential" {
						token = auditToken
					}
					if path == namespacePath && tc.name != "scoped namespace credential reused" {
						token = namespaceToken
					}
					if tc.name == "foreign credential path" {
						path = "infra/binding/data/foreign"
					}
					return OpenBaoBindingNativeRequestCredential{Token: token, Path: path, Namespace: ns, ExpiresAt: time.Now().Add(time.Second)}, nil
				},
			}
			probe, err := NewOpenBaoProviderProbe(broker, issuer, enrollment, checks)
			if err != nil {
				t.Fatal(err)
			}
			var until time.Time
			if scoped {
				var attested OpenBaoCurrentSource
				attested, err = probe.AttestSource(t.Context(), issuer.Audit)
				until = attested.ExpiresAt
				if tc.name == "scoped current" && (attested.Enrollment != openBaoScopedEnrollment(issuer.Audit, enrollment.Generation) ||
					attested.Audit != issuer.Audit || attested.ServerSPKI != enrollment.ServerSPKISHA256) {
					t.Fatal("the active source proof lost native incarnation pins")
				}
			} else {
				until, err = probe.Confirm(t.Context())
			}
			current := tc.name == "current" || tc.name == "scoped current"
			if hits.Load() != tc.hits || (current && (err != nil || !time.Now().Before(until))) ||
				(!current && (!errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero())) {
				t.Fatalf("wrong readiness result at %d control API requests: %v, %v", hits.Load(), until, err)
			}
		})
	}
}

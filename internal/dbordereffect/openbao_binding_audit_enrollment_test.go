// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoBindingAuditEnrollmentChecksLiveScopeAndSettings(t *testing.T) {
	const file = "/bao/data/audit.jsonl"
	for _, scenario := range []string{
		"accepted", "short credential", "wrong namespace", "wrong route", "duplicate credential", "wrong TLS key",
		"second sink", "wrong file", "plaintext accessor", "plaintext header", "wrong epoch",
		"standby", "scope mismatch", "generation mismatch", "expired lease", "wrong order role",
	} {
		t.Run(scenario, func(t *testing.T) {
			const device = "mvp"
			const hashRoute = "sys/audit-hash/" + device
			const epochHMAC = "hmac-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			routes := []string{OpenBaoAuditDevicesPath, OpenBaoEffectAuditHeaderPath(), hashRoute}
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				index := int(calls.Add(1)) - 1
				w.Header().Set("Content-Type", "application/json")
				if index == 0 {
					if r.Method != http.MethodGet || r.URL.RequestURI() != "/v1/sys/health" || r.Header.Get("X-Vault-Token") != "" {
						t.Error("audit verifier sent a credential with its active-instance check")
					}
					_ = json.NewEncoder(w).Encode(map[string]bool{"initialized": true, "standby": scenario == "standby", "sealed": false})
					return
				}
				if index > len(routes) {
					t.Error("audit verifier attempted an extra call")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				route := routes[index-1]
				method := http.MethodGet
				if route == hashRoute {
					method = http.MethodPost
				}
				if r.URL.RequestURI() != "/v1/"+route || r.Method != method || r.Header.Get("X-Vault-Token") != fixtureAuditRouteToken(route) ||
					r.Header.Get("X-Vault-Namespace") != "" || r.Header.Get("X-Vault-No-Request-Forwarding") != "true" {
					t.Error("audit credential left its pinned root API route")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var data map[string]any
				switch route {
				case OpenBaoAuditDevicesPath:
					options := map[string]any{"file_path": file, "mode": "0600", "log_raw": "false", "hmac_accessor": "true"}
					if scenario == "wrong file" {
						options["file_path"] = "/bao/data/foreign.log"
					} else if scenario == "plaintext accessor" {
						options["hmac_accessor"] = "false"
					}
					sink := map[string]any{"description": "fixture", "type": "file", "options": options, "local": false, "path": device + "/"}
					data = map[string]any{device + "/": sink}
					if scenario == "second sink" {
						data["other/"] = sink
					}
				case OpenBaoEffectAuditHeaderPath():
					data = map[string]any{strings.ToLower(OpenBaoEffectRequestHeader): map[string]bool{"hmac": scenario != "plaintext header"}}
				case hashRoute:
					var body nativeOpenBaoAuditBody
					if json.NewDecoder(r.Body).Decode(&body) != nil || body.Input != OpenBaoBindingAuditEpochInput(OpenBaoAuditSource{DeviceEpoch: brokerTestUID(78)}) {
						t.Error("audit verifier hashed a value other than the enrolled salt epoch")
					}
					hash := epochHMAC
					if scenario == "wrong epoch" {
						hash = "hmac-sha256:" + strings.Repeat("b", 64)
					}
					data = map[string]any{"hash": hash}
				}
				response := map[string]any{"request_id": brokerTestNativeID, "lease_id": "", "lease_duration": 0,
					"renewable": false, "data": data, "auth": nil, "wrap_info": nil, "warnings": nil}
				for name, value := range data {
					response[name] = value
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			t.Cleanup(server.Close)
			broker, order, binding := brokerConfig(server)
			scope := broker.AuditClock.Source
			generation := brokerTestUID(90)
			names, err := DatabaseEnrollmentNames(broker.Scope, generation)
			if err != nil {
				t.Fatal(err)
			}
			orderRole, err := names.OrderName(binding.SourceID)
			if err != nil {
				t.Fatal(err)
			}
			scope.Vault.Namespace, scope.MountAccessor = names.Namespace, "kv_binding_mount"
			now := time.Now()
			lease := OpenBaoBindingEnrollmentLease{
				Query: OpenBaoBindingIssuanceQuery{Source: scope, Claim: OpenBaoBindingClaim{
					Target: OpenBaoBindingTarget{Vault: scope.Vault, Binding: binding},
					Request: dborderowner.EffectRequest{RequestID: brokerTestUID(36), Intent: dborderowner.EffectIntent{
						Order: order, Operation: dborderowner.CreateBinding}},
				}},
				Role: orderRole, Policy: orderRole, Generation: generation, ServerSPKISHA256: broker.ServerSPKISHA256,
				IssuedAt: now.Add(-time.Second), ValidUntil: now.Add(3 * time.Second),
			}
			readback := OpenBaoBindingEnrollmentReadback{Lease: lease, Enrollment: openBaoScopedEnrollment(scope, generation), MeasuredAt: now}
			cfg := OpenBaoBindingNativeIssuerConfig{Scope: broker.Scope, Audit: scope, VaultPathPrefix: broker.VaultPathPrefix,
				Generation: generation, EnvironmentScoped: true, AuditDevicePath: device, AuditEpochHMAC: epochHMAC,
				RootCAs: broker.RootCAs, ServerSPKISHA256: broker.ServerSPKISHA256, Timeout: broker.Timeout}
			switch scenario {
			case "wrong TLS key":
				cfg.ServerSPKISHA256[0] ^= 1
				readback.Lease.ServerSPKISHA256 = cfg.ServerSPKISHA256
			case "scope mismatch":
				readback.Lease.Query.Claim.Request.Intent.Order.Key.Scope.Address.ProjectID = "foreign"
			case "generation mismatch":
				readback.Lease.Generation = brokerTestUID(91)
			case "expired lease":
				readback.Lease.ValidUntil = now
			case "wrong order role":
				readback.Lease.Role = "foreign"
			}
			deadline := now.Add(time.Second)
			confirmed, err := NewOpenBaoBindingAuditEnrollment(cfg, file,
				func(_ context.Context, input OpenBaoBindingEnrollmentReadback, route string) (OpenBaoBindingNativeRequestCredential, error) {
					if input != readback {
						t.Error("audit verifier changed the confirmed native readback")
					}
					cred := OpenBaoBindingNativeRequestCredential{Token: fixtureAuditRouteToken(route), Path: route, ExpiresAt: deadline}
					switch scenario {
					case "wrong namespace":
						cred.Namespace = scope.Vault.Namespace
					case "wrong route":
						cred.Path = "sys/audit/another"
					case "duplicate credential":
						cred.Token = fixtureAuditRouteToken(routes[0])
					case "short credential":
						cred.ExpiresAt = now
					}
					return cred, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			expires, err := confirmed.Confirm(t.Context(), readback)
			if scenario == "accepted" {
				if err != nil || !expires.Equal(deadline) || calls.Load() != 4 {
					t.Fatalf("approved audit: deadline=%v requests=%d result=%v", expires, calls.Load(), err)
				}
			} else if err == nil || !expires.IsZero() {
				t.Fatalf("returned an audit enrollment for %s: %v", scenario, err)
			}
		})
	}
}

func fixtureAuditRouteToken(route string) string {
	return "hvs.fixture-" + strings.ReplaceAll(route, "/", "-")
}

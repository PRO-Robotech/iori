// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGProviderProbeCurrentWriter(t *testing.T) {
	for _, tc := range []struct {
		name string
		hits int32
	}{
		{"current", 5},
		{"foreign UID", 1},
		{"denied role create", 5},
		{"authorization error", 3},
		{"different namespace decision", 3},
		{"missing discovery kind", 4},
		{"changed deployed profile", 0},
		{"changed guard revision", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCNPGWriterGuardFixture(t)
			writer := fixture.cfg.Writer
			namespace := fixture.cfg.Namespace
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Header.Get("Authorization") != "Bearer installed-writer" || r.URL.RawQuery != "" {
					t.Error("probe did not use the installed writer for an exact API path")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				enc := json.NewEncoder(w)
				switch r.Method + " " + r.URL.Path {
				case "POST /apis/authentication.k8s.io/v1/selfsubjectreviews":
					uid := writer.UID
					if tc.name == "foreign UID" {
						uid = "different-uid"
					}
					w.WriteHeader(http.StatusCreated)
					_ = enc.Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
						"status": map[string]any{"userInfo": map[string]string{"username": writer.Username, "uid": uid}}})
				case "GET /apis/" + cnpgGroup + "/" + cnpgVersion:
					var resources []map[string]any
					for _, kind := range []string{"Cluster", "Database", "DatabaseRole"} {
						if kind == "DatabaseRole" && tc.name == "missing discovery kind" {
							continue
						}
						resources = append(resources, map[string]any{"name": cnpgResource(kind), "kind": kind, "namespaced": true, "verbs": []string{"create"}})
					}
					_ = enc.Encode(map[string]any{"apiVersion": "v1", "kind": "APIResourceList", "groupVersion": cnpgGroup + "/" + cnpgVersion, "resources": resources})
				case "POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
					var body struct {
						Spec struct {
							ResourceAttributes map[string]string `json:"resourceAttributes"`
						} `json:"spec"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error("invalid self review")
						return
					}
					attrs := body.Spec.ResourceAttributes
					if attrs["namespace"] != namespace.Namespace || attrs["group"] != cnpgGroup || attrs["version"] != cnpgVersion || attrs["verb"] != "create" || len(attrs) != 5 {
						t.Errorf("self review exceeded scope: %v", attrs)
					}
					allowed := tc.name != "denied role create" || attrs["resource"] != "databaseroles"
					status := map[string]any{"allowed": allowed, "denied": !allowed}
					if tc.name == "authorization error" {
						status["evaluationError"] = "authorization evaluation incomplete"
					}
					if tc.name == "different namespace decision" {
						attrs["namespace"] = "foreign"
					}
					w.WriteHeader(http.StatusCreated)
					_ = enc.Encode(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": body.Spec, "status": status})
				default:
					t.Errorf("unexpected request to %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			defer server.Close()
			fixture.cfg.APIServer.Origin, fixture.cfg.APIServer.SPKISHA256 = server.URL, sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
			fixture.lease.APIServer = fixture.cfg.APIServer
			if tc.name == "changed guard revision" {
				fixture.lease.Revision.ResourceVersion = "999"
			}
			guard, err := NewCNPGWriterGuard(fixture.cfg)
			if err != nil {
				t.Fatal(err)
			}
			plan, _, _, _ := cnpgOrderPlanFixture(t)
			plan.Profile.Namespace, plan.Profile.Writer = namespace, writer
			writerConfig := CNPGCreateClientConfig{Origin: server.URL, CAFile: cnpgCreateClientTestCA(t, server.Certificate()),
				ServerSPKISHA256: fixture.cfg.APIServer.SPKISHA256, Timeout: time.Second, Namespace: namespace, Writer: writer,
				Credentials: func(_ context.Context, target NamespaceTarget, identity WriterIdentity) (string, error) {
					if target != namespace || identity != writer {
						t.Error("wrong scoped writer credential selected")
					}
					return "installed-writer", nil
				}, VerifyNamespace: func(context.Context, NamespaceTarget) error { return nil }}
			probe, err := NewCNPGProviderProbe(writerConfig, guard, fixture.cfg.WebhookName, plan.Profile, func(context.Context) (CNPGOrderPlanProfile, error) {
				profile := plan.Profile
				if tc.name == "changed deployed profile" {
					profile.StorageClass = "changed"
				}
				return profile, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			until, err := probe.Confirm(t.Context())
			if calls.Load() != tc.hits || (tc.name == "current" && (err != nil || !until.Equal(fixture.lease.ValidUntil.Add(-cnpgAuditClockSkew)))) ||
				(tc.name != "current" && (!errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero())) {
				t.Fatalf("wrong readiness result at %d native calls: %v, %v", calls.Load(), until, err)
			}
		})
	}
}

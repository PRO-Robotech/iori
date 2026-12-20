// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	materialReviewPath      = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	materialReaderTestToken = "fixture-material-reader-token"
	materialPrivateKey      = "-----BEGIN PRIVATE KEY-----\nfixture-private-key\n-----END PRIVATE KEY-----\n"
)

func TestCNPGMaterialReaderReadsNativeMaterial(t *testing.T) {
	for _, tc := range []struct {
		name      string
		accountCA bool
	}{
		{"generated CA", false},
		{"account CA and TLS", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, f, calls := newMaterialReaderFixture(t, tc.accountCA, nil)
			reader, err := NewCNPGMaterialReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			f.cfg.ReadCurrent, f.cfg.ReadSecrets = reader.ReadCurrent, reader.ReadSecrets
			authority, err := NewCNPGMaterialAuthority(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := authority.VerifyClaim(t.Context(), f.broker, f.claim)
			if err != nil || proof.PasswordSecret != f.material.Query.PasswordSecret || proof.CASecret != f.material.Query.CASecret ||
				proof.TLSSecret != f.material.Query.TLSSecret || proof.Reader != cfg.Reader || f.tlsCalls != 1 {
				t.Fatalf("native material verification failed: %v", err)
			}
			wantCalls := int32(21)
			if tc.accountCA {
				wantCalls += 3
			}
			if calls.Load() != wantCalls {
				t.Fatalf("native requests = %d, want %d", calls.Load(), wantCalls)
			}
			start := time.Now()
			material, err := reader.ReadSecrets(t.Context(), f.material.Query)
			defer clear(material.Password)
			if err != nil || material.Reader != cfg.Reader || !freshMaterialRead(material.MeasuredAt, start, time.Now()) ||
				!bytes.Equal(material.Username, f.material.Username) || !bytes.Equal(material.Password, f.material.Password) ||
				!bytes.Equal(material.PublicCA, f.material.PublicCA) || !bytes.Equal(material.PublicTLSCertificate, f.material.PublicTLSCertificate) {
				t.Fatalf("native Secret read failed: %v", err)
			}
		})
	}
}

func TestCNPGMaterialReaderUsesOnlyVerifiedPublicTLS(t *testing.T) {
	cfg, f, _ := newMaterialReaderFixture(t, true, func(object map[string]any) {
		if object["type"] == "kubernetes.io/tls" {
			t.Error("the material reader retrieved the private TLS Secret")
		}
	})
	revision := f.material.Query.TLSSecret
	cfg.PublicServerCertificate = func(_ context.Context, item CNPGMaterialItem) (CNPGMaterialRevision, []byte, error) {
		if item != revision.Item {
			t.Fatal("public TLS reader received a foreign Secret identity")
		}
		return revision, f.material.PublicTLSCertificate, nil
	}
	reader, err := NewCNPGMaterialReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.ReadCurrent(t.Context(), cfg.Target)
	if err != nil || current.TLSSecret.Revision != revision {
		t.Fatalf("could not read the current TLS metadata: %v", err)
	}
	values, err := reader.ReadSecrets(t.Context(), f.material.Query)
	defer clear(values.Password)
	if err != nil || !bytes.Equal(values.PublicTLSCertificate, f.material.PublicTLSCertificate) {
		t.Fatalf("verified public leaf was unavailable: %v", err)
	}
	revision.ResourceVersion += "9"
	values, err = reader.ReadSecrets(t.Context(), f.material.Query)
	if err == nil || len(values.Password) != 0 || len(values.PublicTLSCertificate) != 0 {
		t.Fatal("the reader released values for a rotated TLS Secret")
	}
}

func TestCNPGMaterialReaderRejectsUnqualifiedOrAmbiguousCurrent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   string
		change func(map[string]any)
	}{
		{"different authenticated reader", "SelfSubjectReview", func(obj map[string]any) {
			materialReaderTestMap(materialReaderTestMap(obj, "status"), "userInfo")["uid"] = uid(999)
		}},
		{"recreated namespace", "Namespace", func(obj map[string]any) {
			materialReaderTestMap(obj, "metadata")["uid"] = uid(999)
		}},
		{"wrong literal API group", "Cluster", func(obj map[string]any) {
			obj["apiVersion"] = "wrong.example/v1"
		}},
		{"stale ready condition", "Cluster", func(obj map[string]any) {
			materialReaderTestMap(obj, "metadata")["generation"] = 2
		}},
		{"missing applied generation", "Database", func(obj map[string]any) {
			delete(materialReaderTestMap(obj, "status"), "observedGeneration")
		}},
		{"role can bypass RLS", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "spec")["bypassrls"] = true
		}},
		{"role has membership", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "spec")["inRoles"] = []string{"pg_read_all_data"}
		}},
		{"role issues a client certificate", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "spec")["clientCertificate"] = map[string]any{"enabled": true}
		}},
		{"client certificate enables issuance by default", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "spec")["clientCertificate"] = map[string]any{}
		}},
		{"client certificate issuance has not been removed", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "spec")["clientCertificate"] = map[string]any{"enabled": false}
			materialReaderTestMap(obj, "status")["clientCertificate"] = map[string]any{"expiration": "2027-01-01T00:00:00Z"}
		}},
		{"password change never observed", "DatabaseRole", func(obj map[string]any) {
			delete(materialReaderTestMap(obj, "status"), "conditions")
		}},
		{"duplicate password change condition", "DatabaseRole", func(obj map[string]any) {
			status := materialReaderTestMap(obj, "status")
			conditions := status["conditions"].([]map[string]any)
			status["conditions"] = append(conditions, conditions[0])
		}},
		{"rotated password observed but not applied", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(obj, "status")["secretResourceVersion"] = "1000"
		}},
		{"missing applied password expiration", "DatabaseRole", func(obj map[string]any) {
			materialReaderTestMap(materialReaderTestMap(obj, "spec"), "password")["duration"] = "1h"
			materialReaderTestMap(materialReaderTestMap(obj, "status"), "password")["expiration"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		}},
		{"password changed after role applied it", "Secret", func(obj map[string]any) {
			materialReaderTestMap(obj, "metadata")["resourceVersion"] = "3010"
		}},
		{"ambiguous controllers on a generated Secret", "Secret", func(obj map[string]any) {
			meta := materialReaderTestMap(obj, "metadata")
			owners := meta["ownerReferences"].([]map[string]any)
			meta["ownerReferences"] = append(owners, owners[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := newMaterialReaderFixture(t, false, func(obj map[string]any) {
				if obj["kind"] == tc.kind {
					tc.change(obj)
				}
			})
			reader, err := NewCNPGMaterialReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reader.ReadCurrent(t.Context(), cfg.Target)
			if result != (CNPGMaterialCurrent{}) || !errors.Is(err, ErrUnresolvedCNPGMaterial) {
				t.Fatalf("read accepted unqualified material: %v", err)
			}
		})
	}
}

func TestCNPGMaterialReaderRejectsUnenrolledQueriesBeforeRemoteCalls(t *testing.T) {
	cfg, f, calls := newMaterialReaderFixture(t, true, nil)
	reader, err := NewCNPGMaterialReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	current := cfg.Target
	current.Database.UID = uid(999)
	if _, err := reader.ReadCurrent(t.Context(), current); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("replacement Database UID accepted: %v", err)
	}
	query := f.material.Query
	query.TLSSecret.Item.Name = "another-named-secret"
	if _, err := reader.ReadSecrets(t.Context(), query); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("unenrolled Secret name accepted: %v", err)
	}
	changedProfile := cfg.Profile
	changedProfile.AdmissionProfileDigest = "sha256:" + strings.Repeat("e", 64)
	cfg.ReadProfile = func(context.Context) (CNPGOrderPlanProfile, error) { return changedProfile, nil }
	reader, err = NewCNPGMaterialReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadCurrent(t.Context(), cfg.Target); !errors.Is(err, ErrUnresolvedCNPGMaterial) || calls.Load() != 0 {
		t.Fatalf("unqualified profile reached the material API: %v", err)
	}
}

func TestCNPGMaterialReaderReturnsNoPartialSecretValues(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string]any, *atomic.Int32)
	}{
		{"rotated CA resourceVersion", func(obj map[string]any, _ *atomic.Int32) {
			if obj["type"] == "Opaque" {
				materialReaderTestMap(obj, "metadata")["resourceVersion"] = "8080"
			}
		}},
		{"old leaf resourceVersion", func(obj map[string]any, _ *atomic.Int32) {
			if obj["type"] == "kubernetes.io/tls" {
				materialReaderTestMap(obj, "metadata")["resourceVersion"] = "1014"
			}
		}},
		{"nonpublic key appended to ca.crt", func(obj map[string]any, _ *atomic.Int32) {
			if obj["type"] == "Opaque" {
				data := obj["data"].(map[string][]byte)
				data["ca.crt"] = append(bytes.Clone(data["ca.crt"]), []byte(materialPrivateKey)...)
			}
		}},
		{"nonpublic key appended to tls.crt", func(obj map[string]any, _ *atomic.Int32) {
			if obj["type"] == "kubernetes.io/tls" {
				data := obj["data"].(map[string][]byte)
				data["tls.crt"] = append(bytes.Clone(data["tls.crt"]), []byte(materialPrivateKey)...)
			}
		}},
		{"namespace replaced after credential read", func(obj map[string]any, namespaceGets *atomic.Int32) {
			if obj["kind"] == "Namespace" && namespaceGets.Add(1) == 2 {
				materialReaderTestMap(obj, "metadata")["uid"] = uid(999)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var namespaceGets atomic.Int32
			cfg, f, _ := newMaterialReaderFixture(t, true, func(obj map[string]any) {
				tc.change(obj, &namespaceGets)
			})
			reader, err := NewCNPGMaterialReader(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.ReadSecrets(t.Context(), f.material.Query)
			if len(got.Username)+len(got.Password)+len(got.PublicCA)+len(got.PublicTLSCertificate) != 0 ||
				got.Query != (CNPGMaterialSecretQuery{}) || !errors.Is(err, ErrUnresolvedCNPGMaterial) ||
				strings.Contains(err.Error(), "fixture-private-key") || strings.Contains(err.Error(), materialTestPassword) {
				t.Fatal("failed read returned partial or unredacted material")
			}
		})
	}
}

func newMaterialReaderFixture(t *testing.T, accountCA bool, change func(map[string]any)) (CNPGMaterialReaderConfig, *materialFixture, *atomic.Int32) {
	t.Helper()
	f := setupMaterialForTrust(t, accountCA)
	q, ok := materialQuery(f.cfg.Namespace, f.order, materialTestPlan, f.accepted)
	if !ok {
		t.Fatal("invalid frozen material query")
	}
	objects := materialReaderTestObjects(f, q)
	calls := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		obj := objects[r.URL.Path]
		method, status := http.MethodGet, http.StatusOK
		if r.URL.Path == materialReviewPath {
			method, status = http.MethodPost, http.StatusCreated
		}
		if obj == nil || r.Method != method || r.URL.Path != r.RequestURI || r.ProtoMajor != 1 ||
			r.Header.Get("Authorization") != "Bearer "+materialReaderTestToken || r.Header.Get("Impersonate-User") != "" ||
			r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Accept") != "application/json" {
			t.Error("request escaped the authenticated named route")
			http.Error(w, materialPrivateKey, http.StatusForbidden)
			return
		}
		if change != nil {
			change(obj)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(obj); err != nil {
			t.Error("failed to encode fixture")
		}
	}))
	t.Cleanup(server.Close)
	planConfig, _, _, _ := cnpgOrderPlanFixture(t)
	profile := planConfig.Profile
	profile.Namespace = q.Namespace
	profile.AccountCA = f.accepted.Target.ServerTrust.CNPGAccountCAEnrollment
	cfg := CNPGMaterialReaderConfig{
		APIServer: CNPGWriterGuardAPIServer{Origin: server.URL, UID: uid(205), SPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)},
		CAFile:    cnpgCreateClientTestCA(t, server.Certificate()), Timeout: 5 * time.Second, Target: q, Reader: f.cfg.Reader,
		Profile: profile, ReadProfile: func(context.Context) (CNPGOrderPlanProfile, error) { return profile, nil },
		Credentials: func(_ context.Context, ns NamespaceTarget, who WriterIdentity) (string, error) {
			if ns != f.cfg.Namespace || who != f.cfg.Reader {
				t.Error("read credential requested outside the enrollment")
				return "", dborderowner.ErrDenied
			}
			return materialReaderTestToken, nil
		},
	}
	return cfg, f, calls
}

func materialReaderTestObjects(f *materialFixture, q CNPGMaterialQuery) map[string]map[string]any {
	ns := q.Namespace.Namespace
	crRoot := "/apis/postgresql.cnpg.io/v1/namespaces/" + ns
	secretRoot := "/api/v1/namespaces/" + ns + "/secrets/"
	namespace := map[string]any{"apiVersion": "v1", "kind": "Namespace",
		"metadata": map[string]any{"name": ns, "uid": q.Namespace.NamespaceUID, "resourceVersion": "9000"},
		"status":   map[string]any{"phase": "Active"}}
	review := map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
		"status": map[string]any{"userInfo": map[string]any{"username": f.cfg.Reader.Username, "uid": f.cfg.Reader.UID}}}
	object := func(kind string, m CNPGMaterialObject, spec, status map[string]any) map[string]any {
		return map[string]any{"apiVersion": "postgresql.cnpg.io/v1", "kind": kind,
			"metadata": map[string]any{"name": m.Revision.Item.Name, "namespace": ns, "uid": m.Revision.Item.UID,
				"generation": m.Generation, "resourceVersion": m.Revision.ResourceVersion},
			"spec": spec, "status": status}
	}
	secret := func(m CNPGMaterialSecret, values map[string][]byte) map[string]any {
		meta := map[string]any{"name": m.Revision.Item.Name, "namespace": ns, "uid": m.Revision.Item.UID, "resourceVersion": m.Revision.ResourceVersion}
		if m.Controller != (CNPGMaterialItem{}) {
			meta["ownerReferences"] = []map[string]any{{"name": m.Controller.Name, "uid": m.Controller.UID,
				"apiVersion": m.ControllerAPIVersion, "kind": m.ControllerKind, "controller": true}}
		}
		return map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": meta, "type": m.Type, "data": values}
	}
	material := f.current
	clusterSpec := map[string]any{}
	tlsName := q.Cluster.Name + "-server"
	if q.TLSSecret != (CNPGMaterialItem{}) {
		tlsName = q.TLSSecret.Name
		clusterSpec["certificates"] = map[string]any{"serverCASecret": q.CASecret, "serverTLSSecret": tlsName}
	}
	cluster := object("Cluster", material.Cluster.CNPGMaterialObject, clusterSpec, map[string]any{
		"phase": "Cluster in healthy state", "currentPrimary": material.Cluster.Primary,
		"conditions":   []map[string]any{{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "observedGeneration": material.Cluster.Generation}},
		"certificates": map[string]any{"serverCASecret": q.CASecret, "serverTLSSecret": tlsName},
	})
	database := object("Database", material.Database.CNPGMaterialObject, map[string]any{
		"cluster": map[string]any{"name": q.Cluster.Name}, "ensure": "present", "name": material.Database.Name, "owner": material.Database.Owner,
	}, map[string]any{"applied": true, "observedGeneration": material.Database.Generation})
	role := object("DatabaseRole", material.RuntimeRole.CNPGMaterialObject, map[string]any{
		"cluster": map[string]any{"name": q.Cluster.Name}, "ensure": "present", "login": true,
		"name": material.RuntimeRole.Name, "password": map[string]any{"mode": "generate"},
	}, map[string]any{
		"applied": true, "observedGeneration": material.RuntimeRole.Generation,
		"secretResourceVersion": material.PasswordSecret.Revision.ResourceVersion,
		"password":              map[string]any{"secretName": q.PasswordSecret},
		"conditions":            []map[string]any{{"type": "PasswordSecretChange", "status": "True", "reason": "ChangeDetected", "message": material.PasswordSecret.Revision.ResourceVersion}},
	})

	objects := map[string]map[string]any{
		materialReviewPath: review, "/api/v1/namespaces/" + ns: namespace,
		crRoot + "/clusters/" + q.Cluster.Name: cluster, crRoot + "/databases/" + q.Database.Name: database,
		crRoot + "/databaseroles/" + q.RuntimeRole.Name: role,
		secretRoot + q.PasswordSecret:                   secret(material.PasswordSecret, map[string][]byte{"username": f.material.Username, "password": f.material.Password, "unrelated": []byte(materialPrivateKey)}),
		secretRoot + q.CASecret:                         secret(material.CASecret, map[string][]byte{"ca.crt": f.material.PublicCA, "ca.key": []byte(materialPrivateKey)}),
	}
	if q.TLSSecret != (CNPGMaterialItem{}) {
		objects[secretRoot+q.TLSSecret.Name] = secret(material.TLSSecret, map[string][]byte{"tls.crt": f.material.PublicTLSCertificate, "tls.key": []byte(materialPrivateKey)})
	}
	return objects
}

func materialReaderTestMap(object map[string]any, field string) map[string]any {
	return object[field].(map[string]any)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGQualificationProfileReadsLiveKubernetes(t *testing.T) {
	t.Run("same namespace", func(t *testing.T) {
		checkCNPGQualificationProfileRead(t, "db-infra", "db-infra", "effect-writer", false)
	})
	t.Run("installed controller", func(t *testing.T) {
		checkCNPGQualificationProfileRead(t, "prt-cnpg", "prt-iori", "iori-controller", false)
	})
	t.Run("installation profile for new environments", func(t *testing.T) {
		checkCNPGQualificationProfileRead(t, "prt-cnpg", "prt-iori", "iori-controller", true)
	})
}

func checkCNPGQualificationProfileRead(t *testing.T, namespace, writerNamespace, writerName string, installationProfile bool) {
	t.Helper()
	plan, draft := nativePlanFixture(t)
	profile := plan.CNPG.Profile
	profile.AdmissionProfileDigest = ""
	profile.Namespace.Namespace = namespace
	profile.Writer.Username = "system:serviceaccount:" + writerNamespace + ":" + writerName
	cfg := CNPGQualificationProfileConfig{
		Timeout: 5 * time.Second, Credentials: func(context.Context) (string, error) { return "read-only-fixture", nil },
		Namespace: profile.Namespace, Actor: dbordereffect.WriterIdentity{Username: "system:serviceaccount:" + namespace + ":qualifier", UID: nativePlanUID(20)},
		ProfileConfigMap: "database-profile", ProfileConfigMapUID: nativePlanUID(21), GuardName: "cnpg-dry-run",
		LiveWebhookConfig: "iori-live", CNPGValidatingWebhookConfig: "cnpg-validators", CNPGMutatingWebhookConfig: "cnpg-mutators",
		OperatorNamespace: "cnpg", OperatorDeployment: "operator", OperatorContainer: "manager",
	}

	fixture := make(map[string]map[string]any)
	add := func(version, resource, kind, namespace, name, uid string, fields map[string]any) map[string]any {
		object := map[string]any{
			"apiVersion": version, "kind": kind, "metadata": map[string]any{
				"namespace": namespace, "name": name, "uid": uid, "resourceVersion": "11", "generation": 2,
			},
		}
		for key, value := range fields {
			object[key] = value
		}
		ref := qualificationResource{version, kind, resource, namespace, name, uid}
		fixture[ref.path()] = object
		return object
	}

	ns := cfg.Namespace.Namespace
	namespaceObject := add("v1", "namespaces", "Namespace", "", ns, cfg.Namespace.NamespaceUID,
		map[string]any{"status": map[string]string{"phase": "Active"}})
	settings, key := profile, "profile.json"
	if installationProfile {
		key = "installation-profile.json"
		settings.Namespace, settings.Writer = dbordereffect.NamespaceTarget{}, dbordereffect.WriterIdentity{}
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	profileObject := add("v1", "configmaps", "ConfigMap", ns, cfg.ProfileConfigMap, cfg.ProfileConfigMapUID,
		map[string]any{"immutable": true, "data": map[string]string{key: string(raw)}})
	guard := add(qualificationAdmission, "validatingadmissionpolicies", "ValidatingAdmissionPolicy", "", cfg.GuardName, nativePlanUID(22),
		map[string]any{"spec": map[string]string{"failurePolicy": "Fail"}, "status": map[string]any{"observedGeneration": 2, "typeChecking": map[string]any{}}})
	add(qualificationAdmission, "validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", "", cfg.GuardName, nativePlanUID(23),
		map[string]any{"spec": map[string]any{"policyName": cfg.GuardName, "validationActions": []string{"Deny", "Audit"}}})
	add("v1", "serviceaccounts", "ServiceAccount", ns, "qualifier", cfg.Actor.UID, nil)
	writer := add("v1", "serviceaccounts", "ServiceAccount", writerNamespace, writerName, profile.Writer.UID, nil)
	add(qualificationRBAC, "roles", "Role", ns, cfg.GuardName, nativePlanUID(24), nil)
	add(qualificationRBAC, "rolebindings", "RoleBinding", ns, cfg.GuardName, nativePlanUID(25), nil)
	add(qualificationAdmission, "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", "", cfg.LiveWebhookConfig, nativePlanUID(26), nil)
	add(qualificationAdmission, "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", "", cfg.CNPGValidatingWebhookConfig, nativePlanUID(27), nil)
	add(qualificationAdmission, "mutatingwebhookconfigurations", "MutatingWebhookConfiguration", "", cfg.CNPGMutatingWebhookConfig, nativePlanUID(28), nil)
	for i, name := range []string{"clusters", "databases", "databaseroles"} {
		add(qualificationCRD, "customresourcedefinitions", "CustomResourceDefinition", "", name+".postgresql.cnpg.io", nativePlanUID(30+i), nil)
	}
	add("apps/v1", "deployments", "Deployment", cfg.OperatorNamespace, cfg.OperatorDeployment, nativePlanUID(29), map[string]any{
		"status": map[string]int{"observedGeneration": 2, "availableReplicas": 1},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []map[string]string{{"name": cfg.OperatorContainer, "image": profile.OperatorImage}},
		}}},
	})
	enrolled := profile
	enrolled.AccountCA = dbordereffect.CNPGAccountCAEnrollment{
		AccountID: profile.Namespace.Scope.Address.AccountID, RootDERSHA256: "sha256:" + strings.Repeat("d", 64),
		CASecret:        dbordereffect.CNPGMaterialItem{Name: "account-server-ca", UID: nativePlanUID(60)},
		CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:pki:root-publisher", UID: nativePlanUID(64)},
		TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:cert-manager:issuer", UID: nativePlanUID(65)},
	}
	serverTrust, err := dbordereffect.CNPGAccountServerTrustCoordinates(enrolled, draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	root := add("v1", "secrets", "Secret", ns, serverTrust.CASecret.Name, serverTrust.CASecret.UID, nil)
	leafUID := nativePlanUID(61)
	leaf := add("v1", "secrets", "Secret", ns, serverTrust.TLSSecret.Name, leafUID, nil)
	for _, secret := range []map[string]any{root, leaf} {
		secret["apiVersion"], secret["kind"] = "meta.k8s.io/v1", "PartialObjectMetadata"
	}
	var mu sync.Mutex
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if req.Method != http.MethodGet || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer read-only-fixture" {
			t.Errorf("unexpected native request %s %s", req.Method, req.URL)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.Contains(req.URL.Path, "/secrets/") &&
			req.Header.Get("Accept") != "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1" {
			t.Error("read requested Secret values")
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		object := fixture[req.URL.Path]
		if object == nil {
			t.Errorf("unexpected native resource %s", req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(object)
	}))
	defer api.Close()
	// The CA loader verifies physical ancestry. The approved plan fixture
	// already creates an isolated trusted directory independently of TMPDIR.
	cfg.Origin, cfg.CAFile = api.URL, filepath.Join(plan.CNPG.ApprovedDirectory, "kubernetes-ca.pem")
	cfg.ServerSPKISHA256 = sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)
	if err := os.WriteFile(cfg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	wrong := cfg
	wrong.ServerSPKISHA256[0] ^= 1
	untrusted, err := NewCNPGQualificationProfileReader(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Read(t.Context()); err == nil {
		t.Fatal("read accepted an API server outside its enrolled serving key")
	}
	reader, err := NewCNPGQualificationProfileReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := reader.Read(t.Context())
	if err != nil || initial.AdmissionProfileDigest == "" || initial.Namespace != profile.Namespace || initial.Writer != profile.Writer {
		t.Fatalf("native profile not observed: %+v (%v)", initial, err)
	}
	repeat, err := reader.Read(t.Context())
	if err != nil || repeat != initial {
		t.Fatalf("unchanged Kubernetes enrollment moved: %+v (%v)", repeat, err)
	}
	if installationProfile {
		other := cfg
		other.Namespace.Scope.Address.EnvironmentID = "ien-00000000000000002"
		otherReader, err := NewCNPGQualificationProfileReader(other)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := otherReader.Read(t.Context())
		expected := initial
		expected.Namespace = other.Namespace
		if err != nil || observed != expected {
			t.Fatalf("installation profile did not bind the second Environment: %+v (%v)", observed, err)
		}
		firstDigest, err := dbordereffect.CNPGOrderPlanProfileDigest(initial)
		if err != nil {
			t.Fatal(err)
		}
		otherDigest, err := dbordereffect.CNPGOrderPlanProfileDigest(observed)
		if err != nil || firstDigest == otherDigest {
			t.Fatalf("different Environments shared a frozen plan profile: %v", err)
		}
		spoofed := settings
		spoofed.Writer = profile.Writer
		forged, err := json.Marshal(spoofed)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		profileObject["data"] = map[string]string{key: string(forged)}
		mu.Unlock()
		if _, err := reader.Read(t.Context()); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("installation profile accepted a supplied writer UID: %v", err)
		}
		mu.Lock()
		profileObject["data"] = map[string]string{key: string(raw)}
		mu.Unlock()
	}
	mu.Lock()
	writer["metadata"].(map[string]any)["uid"] = nativePlanUID(51)
	mu.Unlock()
	changedWriter, err := reader.Read(t.Context())
	if installationProfile {
		if err != nil || changedWriter.Writer.UID != nativePlanUID(51) || changedWriter.AdmissionProfileDigest == initial.AdmissionProfileDigest {
			t.Fatalf("installation read did not reflect the live writer lifetime: %+v (%v)", changedWriter, err)
		}
	} else if !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("scoped read accepted a replacement writer ServiceAccount: %v", err)
	}
	mu.Lock()
	writer["metadata"].(map[string]any)["uid"] = profile.Writer.UID
	mu.Unlock()
	if got, err := reader.ReadServerTLSSecretUID(t.Context(), enrolled, draft.Order); err != nil || got != leafUID {
		t.Fatalf("read failed to confirm the two distinct Secret lifetimes: %v", err)
	}
	mu.Lock()
	leaf["apiVersion"], leaf["kind"] = "v1", "Secret"
	mu.Unlock()
	if got, err := reader.ReadServerTLSSecretUID(t.Context(), enrolled, draft.Order); err == nil || got != "" {
		t.Fatal("read accepted a full Secret as the UID witness")
	}
	mu.Lock()
	leaf["apiVersion"], leaf["kind"] = "meta.k8s.io/v1", "PartialObjectMetadata"
	root["metadata"].(map[string]any)["uid"] = nativePlanUID(62)
	mu.Unlock()
	if got, err := reader.ReadServerTLSSecretUID(t.Context(), enrolled, draft.Order); !errors.Is(err, dborderowner.ErrDenied) || got != "" {
		t.Fatalf("read accepted a replacement root Secret: %v", err)
	}
	mu.Lock()
	guard["metadata"].(map[string]any)["generation"] = 3
	mu.Unlock()
	if _, err := reader.Read(t.Context()); err == nil {
		t.Fatal("read accepted an unobserved policy generation")
	}
	mu.Lock()
	guard["status"].(map[string]any)["observedGeneration"] = 3
	mu.Unlock()
	rotated, err := reader.Read(t.Context())
	if err != nil || rotated.AdmissionProfileDigest == initial.AdmissionProfileDigest {
		t.Fatalf("active admission generation absent from fingerprint: %+v (%v)", rotated, err)
	}
	mu.Lock()
	namespaceObject["metadata"].(map[string]any)["uid"] = nativePlanUID(50)
	mu.Unlock()
	if _, err := reader.Read(t.Context()); err == nil {
		t.Fatal("read accepted a replacement namespace")
	}
}

//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestAssignmentDatabaseCNPGSeparatesPublishedAndNativeProfiles(t *testing.T) {
	dir := protectedFixtureDir(t)
	key, _ := databaseOrderGuardKey(t)
	approval := writeFile(t, dir, "approval.pub", []byte(base64.RawURLEncoding.EncodeToString(key)), 0600)
	caFile, tokenFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "profile.token")
	for _, tc := range []struct {
		name, mode string
		ca, token  any
		unmanaged  bool
		activate   bool
		metrics    bool
		published  bool
		native     bool
	}{
		{name: "native source", ca: caFile, token: tokenFile, native: true},
		{name: "published result", mode: assignmentCNPGPublishedMode, published: true},
		{name: "implicit mode has no source"},
		{name: "unknown mode", mode: "other", ca: caFile, token: tokenFile},
		{name: "native missing CA", token: tokenFile},
		{name: "native missing token", ca: caFile},
		{name: "native reuses credential file", ca: caFile, token: caFile},
		{name: "published includes both credentials", mode: assignmentCNPGPublishedMode, ca: caFile, token: tokenFile},
		{name: "published includes CA", mode: assignmentCNPGPublishedMode, ca: caFile},
		{name: "published includes token", mode: assignmentCNPGPublishedMode, token: tokenFile},
		{name: "published includes empty CA", mode: assignmentCNPGPublishedMode, ca: ""},
		{name: "published includes empty token", mode: assignmentCNPGPublishedMode, token: ""},
		{name: "published includes null CA", mode: assignmentCNPGPublishedMode, ca: json.RawMessage("null")},
		{name: "published includes null token", mode: assignmentCNPGPublishedMode, token: json.RawMessage("null")},
		{name: "unmanaged publication", mode: assignmentCNPGPublishedMode, unmanaged: true},
		{name: "published includes activation", mode: assignmentCNPGPublishedMode, activate: true},
		{name: "published includes tenant metrics", mode: assignmentCNPGPublishedMode, metrics: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kube := map[string]any{
				"origin": "https://api.kube.example", "serverSpkiSha256": strings.Repeat("a", 64), "timeout": "3s",
				"namespaceUid": "655bafb6-4baa-4d64-b6b8-f6d58e96ffa5", "managedQualification": !tc.unmanaged,
			}
			if tc.ca != nil {
				kube["caFile"] = tc.ca
			}
			if tc.token != nil {
				kube["readTokenFile"] = tc.token
			}
			file := map[string]any{
				"version": 1, "webhookName": "cnpg-create.iori.pro-robotech.io", "approvedDirectory": dir,
				"approvalPublicKeyFile": approval, "kubernetes": kube, "tenantMetrics": tc.metrics,
			}
			if tc.mode != "" {
				file["mode"] = tc.mode
			}
			if tc.activate {
				file["qualificationActivation"] = map[string]string{
					"caFile": filepath.Join(dir, "activation.ca"), "certificateFile": filepath.Join(dir, "activation.crt"),
					"writerTokenFile": filepath.Join(dir, "activation.token"),
				}
			}
			raw, err := json.Marshal(file)
			if err != nil {
				t.Fatal(err)
			}
			path := writeFile(t, protectedFixtureDir(t), "cnpg.json", raw, 0600)
			if native, err := LoadAssignmentDatabaseCNPG(path); (native != nil) != tc.native || (err == nil) != tc.native {
				t.Fatalf("native source loader: want accepted=%t, got %v", tc.native, err)
			}
			published, err := loadPublishedAssignmentDatabaseCNPG(path)
			if (published != nil) != tc.published || (err == nil) != tc.published {
				t.Fatalf("published result loader: want accepted=%t, got %v", tc.published, err)
			}
			if published == nil {
				return
			}
			if _, err := published.qualificationReader(dbordereffect.NamespaceTarget{}); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("publication opened a Kubernetes reader: %v", err)
			}
			if err := published.Bind(t.Context(), AssignmentDatabaseOrderRuntimeEnrollment{}, &NativeDatabaseOrderRuntime{}); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("accepted a publication as the controller's source: %v", err)
			}
		})
	}
}

func TestAssignmentDatabaseCNPGComposesInstalledProfile(t *testing.T) {
	const token = "dedicated-profile-reader"
	dir := protectedFixtureDir(t)
	key, _ := databaseOrderGuardKey(t)
	uid := func(id int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", id) }
	profile := dbordereffect.CNPGOrderPlanProfile{
		StorageClass: "standard", StorageGiB: 2, CPURequestMilli: 100, CPULimitMilli: 200, MemoryRequestMiB: 128, MemoryLimitMiB: 256,
		OperatorImage: "registry.example/cnpg:1.31.0@sha256:" + strings.Repeat("a", 64),
		PostgresImage: "registry.example/postgres:18.6@sha256:" + strings.Repeat("b", 64),
	}
	settings, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string]map[string]any{}
	add := func(version, resource, kind, namespace, name string, id int, fields map[string]any) {
		prefix := "/apis/" + version
		if version == "v1" {
			prefix = "/api/v1"
		}
		if namespace != "" {
			prefix += "/namespaces/" + namespace
		}
		if fields == nil {
			fields = map[string]any{}
		}
		fields["apiVersion"], fields["kind"] = version, kind
		fields["metadata"] = map[string]any{"name": name, "namespace": namespace, "uid": uid(id), "resourceVersion": "1", "generation": 1}
		objects[prefix+"/"+resource+"/"+name] = fields
	}
	const ns, admission, rbac = "prt-cnpg", "admissionregistration.k8s.io/v1", "rbac.authorization.k8s.io/v1"
	add("v1", "namespaces", "Namespace", "", ns, 1, map[string]any{"status": map[string]string{"phase": "Active"}})
	add("v1", "configmaps", "ConfigMap", ns, "profile", 2, map[string]any{
		"immutable": true, "data": map[string]string{"installation-profile.json": string(settings)},
	})
	add("v1", "serviceaccounts", "ServiceAccount", ns, "qualifier", 3, nil)
	add("v1", "serviceaccounts", "ServiceAccount", "prt-iori", "iori-controller", 4, nil)
	add(admission, "validatingadmissionpolicies", "ValidatingAdmissionPolicy", "", "guard", 5, map[string]any{
		"spec": map[string]string{"failurePolicy": "Fail"}, "status": map[string]any{"observedGeneration": 1, "typeChecking": map[string]any{}},
	})
	add(admission, "validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", "", "guard", 6, map[string]any{
		"spec": map[string]any{"policyName": "guard", "validationActions": []string{"Deny", "Audit"}},
	})
	add(rbac, "roles", "Role", ns, "guard", 7, nil)
	add(rbac, "rolebindings", "RoleBinding", ns, "guard", 8, nil)
	add(admission, "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", "", "iori-live", 9, nil)
	add(admission, "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", "", "cnpg-validating", 10, nil)
	add(admission, "mutatingwebhookconfigurations", "MutatingWebhookConfiguration", "", "cnpg-mutating", 11, nil)
	for i, resource := range []string{"clusters", "databases", "databaseroles"} {
		add("apiextensions.k8s.io/v1", "customresourcedefinitions", "CustomResourceDefinition", "", resource+".postgresql.cnpg.io", 12+i, nil)
	}
	add("apps/v1", "deployments", "Deployment", ns, "cnpg", 15, map[string]any{
		"status": map[string]int{"observedGeneration": 1, "availableReplicas": 1},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []map[string]string{{"name": "manager", "image": profile.OperatorImage}},
		}}},
	})
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		object := objects[r.URL.Path]
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token || object == nil {
			t.Errorf("unexpected qualification request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(object)
	}))
	defer api.Close()
	pin := sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)
	projection := filepath.Join(dir, testGeneration)
	if err := os.Mkdir(projection, 0700); err != nil {
		t.Fatal(err)
	}
	link(t, testGeneration, filepath.Join(dir, "..data"))
	caFile := filepath.Join(dir, "ca.crt")
	link(t, "..data/ca.crt", caFile)
	writeFile(t, projection, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0440)
	file := assignmentDatabaseCNPGFile{Version: 1, WebhookName: "cnpg-create.iori.pro-robotech.io", ApprovedDirectory: dir,
		ApprovalPublicKeyFile: writeFile(t, dir, "approval.pub", []byte(base64.RawURLEncoding.EncodeToString(key)), 0600),
		Kubernetes: qualificationKube{Origin: api.URL, CAFile: caFile, ServerSPKISHA256: hex.EncodeToString(pin[:]), Timeout: Duration(5 * time.Second),
			TokenFile: writeFile(t, dir, "profile.token", []byte(token), 0600), NamespaceUID: uid(1),
			QualifierUsername: "system:serviceaccount:prt-cnpg:qualifier", QualifierUID: uid(3), ProfileConfigMap: "profile", ProfileConfigMapUID: uid(2),
			GuardName: "guard", LiveWebhookConfig: "iori-live", CNPGValidatingWebhookConfig: "cnpg-validating", CNPGMutatingWebhookConfig: "cnpg-mutating",
			OperatorNamespace: ns, OperatorDeployment: "cnpg", OperatorContainer: "manager"},
	}
	kubeFile := struct {
		qualificationKube
		Timeout string `json:"timeout"`
	}{file.Kubernetes, file.Kubernetes.Timeout.Value().String()}
	raw, err := json.Marshal(struct {
		assignmentDatabaseCNPGFile
		Kubernetes any `json:"kubernetes"`
	}{file, kubeFile})
	if err != nil {
		t.Fatal(err)
	}
	native, err := LoadAssignmentDatabaseCNPG(writeFile(t, dir, "cnpg.json", raw, 0600))
	if err != nil {
		t.Fatal(err)
	}
	fixture := newAssignmentDatabaseOwnerFixture(t)
	enrollment := AssignmentDatabaseOrderRuntimeEnrollment{ConfirmedScopeEnrollment: fixture.session.ConfirmedScopeEnrollment}
	openBao := new(dbordereffect.OpenBaoDatabaseEnrollmentConfig)
	probe := &dborderbridge.NativeDatabaseProviderProbeConfig{OpenBao: dbordereffect.OpenBaoProviderProbeAuthorities{DatabaseEnrollment: openBao}}
	runtime := NativeDatabaseOrderRuntime{ProviderProbe: probe}
	preparing, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := native.Bind(preparing, enrollment, &runtime); err != nil {
		t.Fatal(err)
	}
	cancel()
	cnpg := runtime.Owner.CNPG
	if cnpg.Writer.Namespace.Scope != enrollment.Binding.Scope || cnpg.Writer.Writer.UID != uid(4) ||
		cnpg.Admission.Writer != cnpg.Writer.Writer || cnpg.Observer.Writer != cnpg.Writer.Writer ||
		cnpg.Observer.WebhookName != file.WebhookName || cnpg.Writer.ServerSPKISHA256 != pin ||
		cnpg.Writer.Credentials != nil || cnpg.Writer.RootCAs != nil || cnpg.Writer.VerifyNamespace != nil || cnpg.Observer.ReadAudit != nil ||
		!cnpg.Plan.ApprovalKey.Equal(key) || cnpg.Plan.ApprovedDirectory != dir ||
		runtime.ProviderProbe == probe || probe.CNPGProfile != nil || runtime.ProviderProbe.OpenBao.DatabaseEnrollment != openBao {
		t.Fatal("factory did not compose the confirmed CNPG profile and leave installed authorities available")
	}
	if current, err := runtime.ProviderProbe.CNPGProfile.Read(t.Context()); err != nil || current != cnpg.Plan.Profile {
		t.Fatalf("runtime did not retain a live independent profile reader: %v", err)
	}
	foreign := enrollment
	foreign.Binding.Scope.Address.EnvironmentID = "ien-00000000000000002"
	untouched := NativeDatabaseOrderRuntime{}
	if err := native.Bind(t.Context(), foreign, &untouched); !errors.Is(err, dborderowner.ErrDenied) || untouched.ProviderProbe != nil {
		t.Fatalf("mismatched WAL-confirmed scope reached the runtime: %v", err)
	}
}

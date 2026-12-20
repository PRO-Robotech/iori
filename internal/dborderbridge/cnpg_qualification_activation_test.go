// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestManagedCNPGQualificationActivation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure string
		write   bool
	}{
		{"readback confirms a lost patch response and idempotent repeat", "", true},
		{"guard type checking has not observed current generation", "stale-policy", false},
		{"guard spec was relaxed despite healthy status", "changed-policy", false},
		{"foreign serving authority cannot activate", "wrong-ca", false},
		{"wrong authenticated writer UID", "foreign-writer", false},
		{"generic forbidden cannot prove the dry-run guard", "wrong-probe", false},
		{"inactive RoleBinding guard is detected by its dry-run", "open-binding-probe", false},
		{"qualifier recreated between probe and grant", "recreated-actor", false},
		{"a partial foreign binding is never adopted", "foreign-subject", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, endpoint, fixture := newManagedCNPGQualificationFixture(t, tc.failure)
			writer := func(context.Context) (string, error) { return "test-writer", nil }
			err := reader.ActivateManagedCNPGQualification(t.Context(), writer, "cnpg-create.iori.pro-robotech.io", endpoint)
			if tc.write != (err == nil) {
				t.Fatalf("activation result %v, want write %t", err, tc.write)
			}
			if !tc.write {
				if fixture.livePatches != 0 {
					t.Fatal("failed verification allowed a live RoleBinding patch")
				}
				return
			}
			if err := reader.ActivateManagedCNPGQualification(t.Context(), writer, "cnpg-create.iori.pro-robotech.io", endpoint); err != nil {
				t.Fatalf("repeat activation: %v", err)
			}
			if fixture.probes != 1 || fixture.dryPatches != 1 || fixture.livePatches != 1 {
				t.Fatalf("unexpected exchanges: CNPG probes %d, dry-run patches %d, live patches %d", fixture.probes, fixture.dryPatches, fixture.livePatches)
			}
		})
	}
}

func TestManagedCNPGProfileRestrictsHBAOnlyAfterAccountCAEnrollment(t *testing.T) {
	reader, endpoint, fixture := newManagedCNPGQualificationFixture(t, "")
	writer := func(context.Context) (string, error) { return "test-writer", nil }
	if err := reader.ActivateManagedCNPGQualification(t.Context(), writer, "cnpg-create.iori.pro-robotech.io", endpoint); err != nil {
		t.Fatal(err)
	}
	cfg := reader.config
	bundle, _ := pem.Decode(fixture.ca)
	if bundle == nil {
		t.Fatal("invalid fixture CA")
	}
	source := CNPGQualificationServerCA{
		SecretName: "iori-cnpg-server-ca", SecretUID: nativePlanUID(72),
		RootDERSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(bundle.Bytes)),
		IssuerName:    "bao-iori-cnpg-tenant-server", IssuerUID: nativePlanUID(73),
		CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: nativePlanUID(74)},
		TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: nativePlanUID(75)},
	}
	add := func(ref qualificationResource, fields map[string]any) {
		object := map[string]any{
			"apiVersion": ref.version, "kind": ref.kind, "metadata": map[string]any{
				"name": ref.name, "namespace": ref.namespace, "uid": ref.uid, "resourceVersion": "1", "generation": 1,
			},
		}
		for key, value := range fields {
			object[key] = value
		}
		fixture.objects[ref.path()] = object
	}
	fixture.mu.Lock()
	add(qualificationResource{qualificationAdmission, "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", "", cfg.CNPGValidatingWebhookConfig, nativePlanUID(76)}, nil)
	add(qualificationResource{qualificationAdmission, "MutatingWebhookConfiguration", "mutatingwebhookconfigurations", "", cfg.CNPGMutatingWebhookConfig, nativePlanUID(77)}, nil)
	for i, name := range []string{"clusters", "databases", "databaseroles"} {
		add(qualificationResource{qualificationCRD, "CustomResourceDefinition", "customresourcedefinitions", "", name + ".postgresql.cnpg.io", nativePlanUID(78 + i)}, nil)
	}
	add(qualificationResource{"v1", "Secret", "secrets", cfg.Namespace.Namespace, source.SecretName, source.SecretUID},
		map[string]any{"type": "Opaque", "immutable": true, "data": map[string][]byte{"ca.crt": fixture.ca}})
	add(qualificationResource{cnpgServerCertificateVersion, "Issuer", "issuers", cfg.Namespace.Namespace, source.IssuerName, source.IssuerUID},
		map[string]any{"status": map[string]any{"conditions": []map[string]any{{"type": "Ready", "status": "True", "observedGeneration": 1}}}})
	fixture.mu.Unlock()
	legacy, err := reader.Read(t.Context())
	if err != nil || legacy.RestrictRuntimeHBA {
		t.Fatalf("managed profile without AccountCA enabled the new policy: %v", err)
	}
	cfg.ServerCA = &source
	managed, err := NewCNPGQualificationProfileReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := managed.Read(t.Context())
	if err != nil || !profile.RestrictRuntimeHBA || profile.AccountCA != source.accountEnrollment(cfg.Namespace) {
		t.Fatalf("verified managed AccountCA did not select the new policy: %v", err)
	}
}

type managedCNPGQualificationFixture struct {
	mu                              sync.Mutex
	t                               *testing.T
	failure                         string
	objects                         map[string]map[string]any
	ca                              []byte
	guard, writerUID                string
	binding, actor                  string
	probes, dryPatches, livePatches int
}

func newManagedCNPGQualificationFixture(t *testing.T, failure string) (*CNPGQualificationProfileReader, dbordereffect.CNPGWriterGuardWebhookEndpoint,
	*managedCNPGQualificationFixture,
) {
	t.Helper()
	plan, _ := nativePlanFixture(t)
	profile := plan.CNPG.Profile
	profile.Namespace.Namespace = "prt-cnpg"
	activeNamespace := profile.Namespace
	profile.Namespace, profile.Writer, profile.AdmissionProfileDigest = dbordereffect.NamespaceTarget{}, dbordereffect.WriterIdentity{}, ""
	cfg := CNPGQualificationProfileConfig{
		Namespace: activeNamespace, Actor: dbordereffect.WriterIdentity{Username: dbordereffect.CNPGQualificationActorUsername, UID: nativePlanUID(61)},
		Timeout: 5 * time.Second, Credentials: func(context.Context) (string, error) { return "test-read", nil },
		CAFile: "/test-ca.pem", Managed: true, ProfileConfigMap: dbordereffect.CNPGQualificationProfile, ProfileConfigMapUID: nativePlanUID(62),
		LiveWebhookConfig: "iori-controller-cnpg-create", CNPGValidatingWebhookConfig: "cnpg-validators", CNPGMutatingWebhookConfig: "cnpg-mutators",
		OperatorNamespace: "prt-cnpg", OperatorDeployment: "cnpg", OperatorContainer: "manager",
	}
	cfg.GuardName = dbordereffect.CNPGQualificationGuardName(cfg.Namespace.NamespaceUID, cfg.Actor.UID)
	f := &managedCNPGQualificationFixture{t: t, failure: failure, objects: make(map[string]map[string]any), guard: cfg.GuardName, writerUID: nativePlanUID(63)}
	ns := cfg.Namespace.Namespace
	add := func(ref qualificationResource, release, releaseNS string, fields map[string]any) map[string]any {
		metadata := map[string]any{"name": ref.name, "namespace": ref.namespace, "uid": ref.uid, "resourceVersion": "1", "generation": 1,
			"creationTimestamp": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
			"labels":            map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			"annotations":       map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": releaseNS}}
		object := map[string]any{"apiVersion": ref.version, "kind": ref.kind, "metadata": metadata}
		for key, value := range fields {
			object[key] = value
		}
		f.objects[ref.path()] = object
		return metadata
	}
	namespace := add(qualificationResource{"v1", "Namespace", "namespaces", "", ns, cfg.Namespace.NamespaceUID}, "", "",
		map[string]any{"status": map[string]string{"phase": "Active"}})
	namespace["labels"] = map[string]string{"kubernetes.io/metadata.name": ns}
	actor := qualificationResource{"v1", "ServiceAccount", "serviceaccounts", ns, dbordereffect.CNPGQualificationActorName, cfg.Actor.UID}
	f.actor = actor.path()
	add(actor, "cnpg", ns, map[string]any{"automountServiceAccountToken": false})
	add(qualificationResource{"v1", "ServiceAccount", "serviceaccounts", "prt-iori", "iori-controller", f.writerUID}, "iori", "prt-iori", nil)
	settings, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	add(qualificationResource{"v1", "ConfigMap", "configmaps", ns, cfg.ProfileConfigMap, cfg.ProfileConfigMapUID}, "cnpg", ns,
		map[string]any{"immutable": true, "data": map[string]string{"installation-profile.json": string(settings)}})
	add(qualificationResource{"apps/v1", "Deployment", "deployments", ns, "cnpg", nativePlanUID(69)}, "cnpg", ns,
		map[string]any{"status": map[string]int{"observedGeneration": 1, "availableReplicas": 1},
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []map[string]string{{"name": "manager", "image": profile.OperatorImage}}}}}})
	policy, err := dbordereffect.CNPGManagedQualificationPolicySpec(cfg.Namespace.NamespaceUID, cfg.Actor)
	if err != nil {
		t.Fatal(err)
	}
	observed := 1
	if failure == "stale-policy" {
		observed = 0
	}
	validated := policy["validations"].([]map[string]any)[1]["expression"].(string)
	_, qualification, _ := strings.Cut(validated, ") || (")
	qualification, _, _ = strings.Cut(qualification, " && namespaceObject != null")
	if failure == "changed-policy" {
		policy["failurePolicy"] = "Ignore"
	}
	add(qualificationResource{qualificationAdmission, "ValidatingAdmissionPolicy", "validatingadmissionpolicies", "", f.guard, nativePlanUID(64)}, "iori", "prt-iori",
		map[string]any{"spec": policy, "status": map[string]any{"observedGeneration": observed, "typeChecking": map[string]any{}}})
	add(qualificationResource{qualificationAdmission, "ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings", "", f.guard, nativePlanUID(65)}, "iori", "prt-iori",
		map[string]any{"spec": map[string]any{"policyName": f.guard, "validationActions": []string{"Deny", "Audit"}}})
	add(qualificationResource{qualificationRBAC, "Role", "roles", ns, f.guard, nativePlanUID(66)}, "iori", "prt-iori",
		map[string]any{"rules": []map[string]any{{"apiGroups": []string{"postgresql.cnpg.io"}, "resources": []string{"clusters", "databases", "databaseroles"}, "verbs": []string{"create"}}}})
	binding := qualificationResource{qualificationRBAC, "RoleBinding", "rolebindings", ns, f.guard, nativePlanUID(67)}
	f.binding = binding.path()
	bindingMeta := add(binding, "iori", "prt-iori", map[string]any{"roleRef": map[string]string{
		"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": f.guard}})
	bindingMeta["annotations"].(map[string]string)[qualificationActivationAnnotation] = ""
	if failure == "foreign-subject" {
		f.objects[f.binding]["subjects"] = []map[string]string{{"kind": "ServiceAccount", "name": "foreign", "namespace": ns}}
	}
	api := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(api.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	f.ca = ca
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(api.Certificate())
	cfg.Origin, cfg.ServerSPKISHA256 = api.URL, sha256.Sum256(api.Certificate().RawSubjectPublicKeyInfo)
	add(qualificationResource{qualificationAdmission, "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", "", cfg.LiveWebhookConfig, nativePlanUID(68)}, "iori", "prt-iori",
		map[string]any{"webhooks": []map[string]any{{"name": "cnpg-create.iori.pro-robotech.io", "failurePolicy": "Fail", "matchPolicy": "Exact",
			"sideEffects": "NoneOnDryRun", "admissionReviewVersions": []string{"v1"}, "timeoutSeconds": 5,
			"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": ns}},
			"rules": []map[string]any{{"operations": []string{"CREATE"}, "apiGroups": []string{"postgresql.cnpg.io"}, "apiVersions": []string{"v1"},
				"resources": []string{"clusters", "databases", "databaseroles"}, "scope": "Namespaced"}},
			"clientConfig": map[string]any{"caBundle": base64.StdEncoding.EncodeToString(ca), "service": map[string]any{
				"namespace": "prt-iori", "name": "iori-controller-native-create", "path": "/validate-cnpg-create", "port": 443}},
			"matchConditions": []map[string]string{{"name": strings.TrimPrefix(f.guard, "iori-cnpg-"), "expression": "!(" + qualification + ")"}},
		}}})
	reader, err := NewCNPGQualificationProfileReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := dbordereffect.CNPGWriterGuardWebhookEndpoint{ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create", ServicePort: 443, CABundleSHA256: sha256.Sum256(ca)}
	if failure == "wrong-ca" {
		endpoint.CABundleSHA256[0] ^= 1
	}
	return reader, endpoint, f
}

func (f *managedCNPGQualificationFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fixture := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	denial := func(policy, group, kind, name, message string) {
		cause := fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s", policy, policy, message)
		fixture(http.StatusForbidden, map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Forbidden", "code": 403,
			"details": map[string]any{"group": group, "kind": kind, "name": name, "causes": []map[string]string{{"message": cause}}}})
	}
	if r.Method == http.MethodGet && r.Header.Get("Authorization") == "Bearer test-read" && f.objects[r.URL.Path] != nil && r.URL.RawQuery == "" {
		fixture(http.StatusOK, f.objects[r.URL.Path])
		return
	}
	if r.Header.Get("Authorization") != "Bearer test-writer" {
		f.t.Error("native exchange used an unexpected credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/apis/authentication.k8s.io/v1/selfsubjectreviews":
		uid := f.writerUID
		if f.failure == "foreign-writer" {
			uid = nativePlanUID(99)
		}
		fixture(http.StatusCreated, map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
			"status": map[string]any{"userInfo": map[string]string{"username": managedQualificationWriter, "uid": uid}}})
	case r.Method == http.MethodPost && r.URL.Path == "/apis/postgresql.cnpg.io/v1/namespaces/prt-cnpg/databases":
		query := r.URL.Query()
		manager := query.Get("fieldManager")
		if len(query) != 3 || query.Get("dryRun") != "All" || query.Get("fieldValidation") != "Strict" ||
			!strings.HasPrefix(manager, dbordereffect.CNPGQualificationProbePrefix) || !jwsv1.ValidJTI(strings.TrimPrefix(manager, dbordereffect.CNPGQualificationProbePrefix)) {
			f.t.Errorf("wrong guard probe %s", r.URL)
		}
		f.probes++
		if f.failure == "recreated-actor" {
			f.objects[f.actor]["metadata"].(map[string]any)["uid"] = nativePlanUID(90)
		}
		guard := f.guard
		if f.failure == "wrong-probe" {
			guard = "foreign-policy"
		}
		denial(guard, "postgresql.cnpg.io", "databases", dbordereffect.CNPGQualificationProbeName, dbordereffect.CNPGQualificationProbeDenial+manager)
	case r.Method == http.MethodPatch && r.URL.Path == f.binding:
		var patch []struct {
			Op, Path string
			Value    json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&patch) != nil || len(patch) != 5 || patch[0].Op != "test" || patch[0].Path != "/metadata/uid" ||
			patch[1].Op != "test" || patch[1].Path != "/metadata/resourceVersion" || patch[2].Op != "test" || patch[2].Path != qualificationActivationPointer ||
			patch[3].Op != "replace" || patch[3].Path != qualificationActivationPointer || patch[4].Op != "add" || patch[4].Path != "/subjects" ||
			!qualificationJSONEquals(patch[4].Value, managedQualificationSubject()) {
			f.t.Error("qualification patch was not limited to the exact subject and activation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.RawQuery == "dryRun=All" {
			f.dryPatches++
			if f.failure == "open-binding-probe" {
				fixture(http.StatusOK, f.objects[f.binding])
			} else {
				denial(dbordereffect.CNPGQualificationAccessPolicy, "rbac.authorization.k8s.io", "rolebindings", f.guard, dbordereffect.CNPGQualificationAccessDenial)
			}
			return
		}
		f.livePatches++
		var stamp string
		if json.Unmarshal(patch[3].Value, &stamp) != nil || !qualificationActivationDigest.MatchString(stamp) || f.probes != 1 || f.dryPatches != 1 {
			f.t.Error("live activation preceded both native guard probes")
		}
		binding := f.objects[f.binding]
		meta := binding["metadata"].(map[string]any)
		binding["subjects"], meta["resourceVersion"] = managedQualificationSubject(), "2"
		meta["annotations"].(map[string]string)[qualificationActivationAnnotation] = stamp
		fixture(http.StatusGatewayTimeout, map[string]string{"kind": "Status"})
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

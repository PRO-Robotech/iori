// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	registrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/cel/environment"
)

func TestUnsealStateAdmission(t *testing.T) {
	path := os.Getenv("IORI_TEST_UNSEAL_STATE_FIXTURE")
	if path == "" {
		t.Skip("run test_unseal_state_admission_uses_pinned_api_server_cel in bootstrap.py")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input struct {
		Policy      registrationv1.ValidatingAdmissionPolicySpec
		Reservation corev1.ConfigMap
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}

	const (
		policyName = "iori-openbao-unseal-state"
		namespace  = "prt-openbao"
		controller = "system:serviceaccount:prt-openbao:openbao-platform-controller"
		helm       = "helm-installer"
		uidPin     = "iori.pro-robotech.io/shamir-secret-uid"
		clusterID  = "12345678-1234-4321-8abc-123456789abc"
		secretUID  = "abcdef01-2345-4678-9abc-def012345678"
		active     = corev1.NamespaceActive
	)
	if input.Reservation.Name != "openbao-unseal-state" || input.Reservation.Namespace != namespace {
		t.Fatal("expected the rendered OpenBao unseal state ConfigMap")
	}
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	policy := compilePolicy(t, env, input.Policy)
	if policy.resource != corev1.SchemeGroupVersion.WithResource("configmaps") {
		t.Fatalf("expected the unseal state policy to match core/v1 ConfigMaps, got %s", policy.resource)
	}
	check := func(name string, operation admissionv1.Operation, actor string, phase corev1.NamespacePhase,
		object, oldObject *corev1.ConfigMap, want string,
	) {
		t.Run(name, func(t *testing.T) {
			test := scenario{Policy: policyName}
			test.Input.Object = unsealConfigMapJSON(t, object)
			test.Input.OldObject = unsealConfigMapJSON(t, oldObject)
			request := &test.Input.Request
			request.Operation = operation
			if object == nil {
				request.Name, request.Namespace = oldObject.Name, oldObject.Namespace
			} else {
				request.Name, request.Namespace = object.Name, object.Namespace
			}
			request.UserInfo.Username = actor
			test.Input.NamespaceObject.Status.Phase = phase
			if got := policy.evaluate(t, test); got != want {
				t.Fatalf("%s decided %q, want %q", policyName, got, want)
			}
		})
	}
	immutable, mutable := true, false
	reservation := &input.Reservation
	reserved := reservation.DeepCopy()
	reserved.UID = "cafe0000-0000-4000-8000-000000000001"
	reserved.ResourceVersion = "23"
	// Admission receives the full object after the controller's merge patch.
	// The UID, resource version, and Helm metadata come from the reservation.
	ready := reserved.DeepCopy()
	ready.Annotations[uidPin] = secretUID
	ready.Immutable = &immutable
	ready.Data = map[string]string{"cluster-id": clusterID}
	prepopulated := ready.DeepCopy()
	prepopulated.UID, prepopulated.ResourceVersion = "", ""

	check("create/helm-reservation", admissionv1.Create, helm, active, reservation, nil, "allow")
	check("create/already-ready", admissionv1.Create, helm, active, prepopulated, nil, "deny")
	for _, tc := range []struct {
		name   string
		change func(*corev1.ConfigMap)
	}{
		{"data", func(cm *corev1.ConfigMap) { cm.Data = map[string]string{"cluster-id": clusterID} }},
		{"binary-data", func(cm *corev1.ConfigMap) { cm.BinaryData = map[string][]byte{"other": {1}} }},
		{"immutable", func(cm *corev1.ConfigMap) { cm.Immutable = &immutable }},
		{"no-retention", func(cm *corev1.ConfigMap) { delete(cm.Annotations, "helm.sh/resource-policy") }},
		{"wrong-helm-release", func(cm *corev1.ConfigMap) { cm.Annotations["meta.helm.sh/release-name"] = "foreign" }},
	} {
		object := reservation.DeepCopy()
		tc.change(object)
		check("create/"+tc.name, admissionv1.Create, helm, active, object, nil, "deny")
	}

	check("update/controller-exact-patch", admissionv1.Update, controller, active, ready, reserved, "allow")
	check("update/helm", admissionv1.Update, helm, active, ready, reserved, "deny")
	check("update/openbao-server", admissionv1.Update, "system:serviceaccount:prt-openbao:openbao", active, ready, reserved, "deny")
	check("update/foreign-controller", admissionv1.Update, "system:serviceaccount:other:openbao-platform-controller",
		active, ready, reserved, "deny")
	check("update/already-ready", admissionv1.Update, controller, active, ready, ready, "deny")
	repinned := ready.DeepCopy()
	repinned.Annotations[uidPin] = "abcdef01-2345-4678-9abc-def012345679"
	check("update/replace-sealed-shamir-uid", admissionv1.Update, controller, active, repinned, ready, "deny")
	for _, tc := range []struct {
		name   string
		change func(*corev1.ConfigMap)
	}{
		{"mutable", func(cm *corev1.ConfigMap) { cm.Immutable = &mutable }},
		{"nil-cluster-id", func(cm *corev1.ConfigMap) { cm.Data["cluster-id"] = "00000000-0000-0000-0000-000000000000" }},
		{"nil-shamir-uid", func(cm *corev1.ConfigMap) { cm.Annotations[uidPin] = "00000000-0000-0000-0000-000000000000" }},
		{"missing-cluster-id", func(cm *corev1.ConfigMap) { cm.Data = nil }},
		{"wrong-data-key", func(cm *corev1.ConfigMap) { cm.Data = map[string]string{"other": clusterID} }},
		{"extra-data", func(cm *corev1.ConfigMap) { cm.Data["other"] = "value" }},
		{"bad-cluster-id-format", func(cm *corev1.ConfigMap) { cm.Data["cluster-id"] = strings.ToUpper(clusterID) }},
		{"binary-data", func(cm *corev1.ConfigMap) { cm.BinaryData = map[string][]byte{"other": {1}} }},
		{"missing-shamir-uid", func(cm *corev1.ConfigMap) { delete(cm.Annotations, uidPin) }},
		{"wrong-pin-key", func(cm *corev1.ConfigMap) {
			delete(cm.Annotations, uidPin)
			cm.Annotations["example.invalid/other"] = secretUID
		}},
		{"bad-shamir-uid-format", func(cm *corev1.ConfigMap) { cm.Annotations[uidPin] = secretUID[:len(secretUID)-1] }},
		{"extra-annotation", func(cm *corev1.ConfigMap) { cm.Annotations["example.invalid/other"] = "value" }},
		{"changes-helm-owner", func(cm *corev1.ConfigMap) { cm.Annotations["meta.helm.sh/release-name"] = "foreign" }},
		{"changes-owner-label", func(cm *corev1.ConfigMap) { cm.Labels["app.kubernetes.io/managed-by"] = "foreign" }},
		{"generate-name", func(cm *corev1.ConfigMap) { cm.GenerateName = "unseal-" }},
		{"finalizer", func(cm *corev1.ConfigMap) { cm.Finalizers = []string{"example.invalid/unseal"} }},
		{"owner-reference", func(cm *corev1.ConfigMap) {
			cm.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "foreign", UID: "foreign"}}
		}},
	} {
		object := ready.DeepCopy()
		tc.change(object)
		check("update/"+tc.name, admissionv1.Update, controller, active, object, reserved, "deny")
	}
	for _, tc := range []struct {
		name   string
		change func(*corev1.ConfigMap)
	}{
		{"foreign-label", func(cm *corev1.ConfigMap) { cm.Labels["foreign"] = "true" }},
		{"generated", func(cm *corev1.ConfigMap) { cm.GenerateName = "foreign-" }},
		{"finalizer", func(cm *corev1.ConfigMap) { cm.Finalizers = []string{"example.invalid/unseal"} }},
		{"owner", func(cm *corev1.ConfigMap) {
			cm.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "foreign", UID: "foreign"}}
		}},
		{"non-helm", func(cm *corev1.ConfigMap) { cm.Annotations = nil }},
		{"populated", func(cm *corev1.ConfigMap) { cm.Data = map[string]string{"cluster-id": clusterID} }},
		{"binary-data", func(cm *corev1.ConfigMap) { cm.BinaryData = map[string][]byte{"other": {1}} }},
		{"immutable", func(cm *corev1.ConfigMap) { cm.Immutable = &immutable }},
	} {
		oldObject := reserved.DeepCopy()
		tc.change(oldObject)
		check("update/from-"+tc.name, admissionv1.Update, controller, active, ready, oldObject, "deny")
	}

	check("delete/active-namespace-reservation", admissionv1.Delete, helm, active, nil, reserved, "deny")
	check("delete/active-namespace-ready", admissionv1.Delete, controller, active, nil, ready, "deny")
	check("delete/terminating-namespace", admissionv1.Delete, "system:controller:namespace-controller",
		corev1.NamespaceTerminating, nil, ready, "allow")
	otherName := ready.DeepCopy()
	otherName.Name = "another-configmap"
	check("delete/other-configmap", admissionv1.Delete, helm, active, nil, otherName, "skip")
	otherNamespace := prepopulated.DeepCopy()
	otherNamespace.Namespace = "other"
	check("create/other-namespace", admissionv1.Create, helm, active, otherNamespace, nil, "skip")
}

func unsealConfigMapJSON(t *testing.T, configMap *corev1.ConfigMap) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(configMap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

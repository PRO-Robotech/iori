// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	registrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/admission"
	admissioncel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/rules"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
)

type managedHTTPSCase struct {
	Description  string
	Request      admissionv1.AdmissionRequest
	Object, Old  json.RawMessage
	NamespaceUID types.UID
	Want         bool
}

type managedHTTPSPolicy struct {
	name            string
	match, validate admissioncel.ConditionEvaluator
	rules           []registrationv1.NamedRuleWithOperations
}

func TestManagedHTTPSIssuerAdmission(t *testing.T) {
	path := os.Getenv("IORI_TEST_MANAGED_HTTPS_FIXTURE")
	if path == "" {
		t.Skip("run test_managed_https_admission_uses_pinned_api_server_cel in bootstrap.py")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input struct {
		Policies map[string]registrationv1.ValidatingAdmissionPolicySpec
		Cases    []managedHTTPSCase
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	if len(input.Policies) == 0 || len(input.Cases) == 0 {
		t.Fatal("managed HTTPS policy or request fixture is empty")
	}

	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	policies := make([]managedHTTPSPolicy, 0, len(input.Policies))
	for _, name := range slices.Sorted(maps.Keys(input.Policies)) {
		t.Run("compile/"+name, func(t *testing.T) {
			spec := input.Policies[name]
			if spec.FailurePolicy == nil || *spec.FailurePolicy != registrationv1.Fail ||
				spec.MatchConstraints == nil || len(spec.MatchConstraints.ResourceRules) == 0 {
				t.Fatal("managed HTTPS admission policy must enforce its resource rules and fail closed")
			}
			match, validate := compilePolicyConditions(t, env, spec)
			policies = append(policies, managedHTTPSPolicy{name, match, validate, spec.MatchConstraints.ResourceRules})
		})
	}
	if t.Failed() {
		return
	}
	covered := make(map[string]bool, len(policies))
	decisions := 0
	for _, tc := range input.Cases {
		t.Run(tc.Description, func(t *testing.T) {
			decisions++
			evaluateManagedHTTPSRequest(t, policies, covered, tc, false)
			if tc.Request.SubResource == "token" {
				t.Run("wire", func(t *testing.T) {
					decisions++
					evaluateManagedHTTPSRequest(t, policies, covered, tc, true)
				})
			}
		})
	}
	for _, p := range policies {
		if !covered[p.name] {
			t.Errorf("rendered policy %s matched no scenario", p.name)
		}
	}
	t.Logf("evaluated %d policies and %d decisions", len(policies), decisions)
}

func evaluateManagedHTTPSRequest(t *testing.T, policies []managedHTTPSPolicy, covered map[string]bool,
	tc managedHTTPSCase, wireToken bool,
) {
	t.Helper()
	q := tc.Request
	resource := schema.GroupVersionResource(q.Resource)
	kind := resource.GroupVersion().WithKind(map[string]string{
		"serviceaccounts": "ServiceAccount", "roles": "Role", "rolebindings": "RoleBinding",
		"issuers": "Issuer", "clusterissuers": "ClusterIssuer", "certificates": "Certificate",
		"certificaterequests": "CertificateRequest", "pods": "Pod", "secrets": "Secret",
	}[resource.Resource])
	if kind.Kind == "" || q.UserInfo.Username == "" {
		t.Fatalf("incomplete admission fixture for %s", tc.Description)
	}
	old, _ := fixtureObject(t, tc.Old, q.Namespace, kind)
	var object runtime.Object
	if resource.Resource == "serviceaccounts" && q.SubResource == "token" {
		kind = authenticationv1.SchemeGroupVersion.WithKind("TokenRequest")
		var token authenticationv1.TokenRequest
		if err := json.Unmarshal(tc.Object, &token); err != nil {
			t.Fatal(err)
		}
		token.SetGroupVersionKind(kind)
		object = &token
		// TokenRequest encodes a missing boundObjectRef as null. Exercise its
		// typed object and the JSON representation read by CEL.
		if wireToken {
			raw, err := json.Marshal(&token)
			if err != nil {
				t.Fatal(err)
			}
			object, _ = fixtureObject(t, raw, q.Namespace, kind)
		}
	} else {
		object, _ = fixtureObject(t, tc.Object, q.Namespace, kind)
	}

	var options runtime.Object
	switch q.Operation {
	case admissionv1.Create:
		options = &metav1.CreateOptions{}
	case admissionv1.Update:
		options = &metav1.UpdateOptions{}
	case admissionv1.Delete:
		options = &metav1.DeleteOptions{}
	default:
		t.Fatalf("unsupported admission operation %q", q.Operation)
	}
	if len(q.Options.Raw) != 0 {
		if err := json.Unmarshal(q.Options.Raw, options); err != nil {
			t.Fatal(err)
		}
	}
	actor := &user.DefaultInfo{Name: q.UserInfo.Username, Groups: q.UserInfo.Groups}
	attrs := admission.NewAttributesRecord(object, old, kind, q.Namespace, q.Name, resource,
		q.SubResource, admission.Operation(q.Operation), options, false, actor)
	versioned, err := admission.NewVersionedAttributes(attrs, kind, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := admissioncel.CreateAdmissionRequest(attrs, q.Resource, metav1.GroupVersionKind(kind))
	var namespace *corev1.Namespace
	if q.Namespace != "" {
		namespace = admissioncel.CreateNamespaceObject(&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: q.Namespace, UID: tc.NamespaceUID},
		})
	}

	var denied []string
	for _, p := range policies {
		if !slices.ContainsFunc(p.rules, func(rule registrationv1.NamedRuleWithOperations) bool {
			match := rules.Matcher{Rule: rule.RuleWithOperations, Attr: attrs}
			return match.Matches() && (len(rule.ResourceNames) == 0 || slices.Contains(rule.ResourceNames, q.Name))
		}) || !evaluateConditions(t, p.match, versioned, request, nil, celconfig.RuntimeCELCostBudgetMatchConditions) {
			continue
		}
		covered[p.name] = true
		if !evaluateConditions(t, p.validate, versioned, request, namespace, celconfig.RuntimeCELCostBudget) {
			denied = append(denied, p.name)
		}
	}
	if allowed := len(denied) == 0; allowed != tc.Want {
		t.Fatalf("allowed=%v, want %v, denying policies %v", allowed, tc.Want, denied)
	}
}

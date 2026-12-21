// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/cel-go/cel"
	celtypes "github.com/google/cel-go/common/types"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistration "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kubejson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/admission"
	admissioncel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	requestinfo "k8s.io/apiserver/pkg/endpoints/request"
)

type variable admissionregistration.Variable

func (v variable) GetExpression() string    { return v.Expression }
func (v variable) GetName() string          { return v.Name }
func (v variable) ReturnTypes() []*cel.Type { return []*cel.Type{cel.AnyType} }

type validation string

func (v validation) GetExpression() string    { return string(v) }
func (v validation) ReturnTypes() []*cel.Type { return []*cel.Type{cel.BoolType} }

type scenario struct {
	Name, Expected, Policy string
	Input                  struct {
		Object, OldObject json.RawMessage
		Request           admissionv1.AdmissionRequest
		NamespaceObject   corev1.Namespace
		Params            *rbacv1.ClusterRole
	}
}

type compiledPolicy struct {
	match, validate admissioncel.ConditionEvaluator
	rule            admissionregistration.NamedRuleWithOperations
	resource        schema.GroupVersionResource
	kind            schema.GroupVersionKind
}

func TestDatabaseTokenRequestAuthorizationAttributes(t *testing.T) {
	factory := &requestinfo.RequestInfoFactory{APIPrefixes: sets.NewString("api", "apis"), GrouplessAPIPrefixes: sets.NewString("api")}
	const prefix = "/api/v1/namespaces/prt-openbao/serviceaccounts"
	for _, tt := range []struct {
		url, name, subresource string
	}{
		{prefix + "/openbao-platform-controller/token", "openbao-platform-controller", "token"},
		{prefix + "/other/token", "other", "token"},
		{prefix, "", ""},
	} {
		info, err := factory.NewRequestInfo(httptest.NewRequest(http.MethodPost, tt.url, nil))
		if err != nil || !info.IsResourceRequest || info.APIVersion != "v1" || info.APIGroup != "" ||
			info.Verb != "create" || info.Namespace != "prt-openbao" || info.Resource != "serviceaccounts" ||
			info.Name != tt.name || info.Subresource != tt.subresource {
			t.Fatalf("unexpected authorizer attributes for %s: %+v, %v", tt.url, info, err)
		}
	}
}

// TestDatabaseGuardCEL evaluates the rendered database and trust policies with the API server CEL
// engine. The fixture supplies admission inputs without Kubernetes credentials.
func TestDatabaseGuardCEL(t *testing.T) {
	var fixture struct {
		Policies  map[string]admissionregistration.ValidatingAdmissionPolicySpec
		Scenarios []scenario
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "python3", "fixture.py").Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		t.Fatalf("render database admission fixture: %v\n%s", err, exit.Stderr)
	}
	if err != nil {
		t.Fatalf("render database admission fixture: %v", err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("decode database admission fixture: %v", err)
	}
	if len(fixture.Policies) == 0 || len(fixture.Scenarios) == 0 {
		t.Fatal("database admission fixture is empty")
	}

	policies := make(map[string]compiledPolicy, len(fixture.Policies))
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	for _, name := range slices.Sorted(maps.Keys(fixture.Policies)) {
		t.Run("compile/"+name, func(t *testing.T) {
			policies[name] = compilePolicy(t, env, fixture.Policies[name])
		})
	}
	if t.Failed() {
		return
	}
	covered := make(map[string]bool, len(policies))
	for _, test := range fixture.Scenarios {
		t.Run(test.Name, func(t *testing.T) {
			policy, ok := policies[test.Policy]
			if !ok {
				t.Fatalf("fixture refers to unrendered policy %q", test.Policy)
			}
			covered[test.Policy] = true
			if got := policy.evaluate(t, test); got != test.Expected {
				t.Fatalf("%s decided %q, want %q", test.Policy, got, test.Expected)
			}
		})
	}
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		if !covered[name] {
			t.Errorf("rendered policy %q has no scenarios", name)
		}
	}
	t.Logf("compiled %d policies and exercised %d scenarios", len(policies), len(fixture.Scenarios))
}

func compilePolicy(t *testing.T, env *environment.EnvSet, spec admissionregistration.ValidatingAdmissionPolicySpec) compiledPolicy {
	t.Helper()
	if spec.FailurePolicy == nil || *spec.FailurePolicy != admissionregistration.Fail {
		t.Fatal("database admission policy must fail closed")
	}
	if spec.MatchConstraints == nil || len(spec.MatchConstraints.ResourceRules) != 1 {
		t.Fatal("expected one resource rule")
	}
	rule := spec.MatchConstraints.ResourceRules[0]
	if len(rule.APIGroups) != 1 || len(rule.APIVersions) != 1 || len(rule.Resources) == 0 {
		t.Fatalf("expected one resource group and version: %+v", rule)
	}
	resource, subresource, _ := strings.Cut(rule.Resources[0], "/")
	resourceVersion := schema.GroupVersion{Group: rule.APIGroups[0], Version: rule.APIVersions[0]}
	objectVersion := resourceVersion
	kind := map[string]string{
		"pods": "Pod", "serviceaccounts": "ServiceAccount", "roles": "Role", "rolebindings": "RoleBinding",
		"certificates": "Certificate", "issuers": "Issuer", "certificaterequests": "CertificateRequest", "secrets": "Secret",
		"networkpolicies": "NetworkPolicy", "bundles": "Bundle", "configmaps": "ConfigMap",
	}[resource]
	if resource == "serviceaccounts" && subresource == "token" {
		kind, objectVersion.Group = "TokenRequest", "authentication.k8s.io"
	}
	if kind == "" {
		t.Fatalf("unsupported fixture resource %q", resource)
	}

	match, validate := compilePolicyConditions(t, env, spec)
	return compiledPolicy{match: match, validate: validate, rule: rule, resource: resourceVersion.WithResource(resource), kind: objectVersion.WithKind(kind)}
}

func compilePolicyConditions(t *testing.T, env *environment.EnvSet, spec admissionregistration.ValidatingAdmissionPolicySpec) (
	admissioncel.ConditionEvaluator, admissioncel.ConditionEvaluator,
) {
	t.Helper()
	compiler, err := admissioncel.NewCompositedCompiler(env)
	if err != nil {
		t.Fatal(err)
	}
	options := admissioncel.OptionalVariableDeclarations{HasAuthorizer: true, HasParams: spec.ParamKind != nil}
	for _, v := range spec.Variables {
		result := compiler.CompileAndStoreVariable(variable(v), options, environment.NewExpressions)
		if result.Error != nil {
			t.Fatalf("compile variable %s: %v", v.Name, result.Error)
		}
	}
	matches := make([]admissioncel.ExpressionAccessor, 0, len(spec.MatchConditions))
	for _, condition := range spec.MatchConditions {
		expression := matchconditions.MatchCondition(condition)
		matches = append(matches, &expression)
	}
	validations := make([]admissioncel.ExpressionAccessor, 0, len(spec.Validations))
	for _, expression := range spec.Validations {
		validations = append(validations, validation(expression.Expression))
	}
	match := compiler.CompileCondition(matches, options, environment.NewExpressions)
	validate := compiler.CompileCondition(validations, options, environment.NewExpressions)
	if errs := match.CompilationErrors(); len(errs) > 0 {
		t.Fatalf("compile match conditions: %v", errs)
	}
	if errs := validate.CompilationErrors(); len(errs) > 0 {
		t.Fatalf("compile validations: %v", errs)
	}
	return match, validate
}

func (p compiledPolicy) evaluate(t *testing.T, test scenario) string {
	t.Helper()
	q := test.Input.Request
	resource := p.resource.Resource
	if q.SubResource != "" {
		resource += "/" + q.SubResource
	}
	if !slices.Contains(p.rule.Resources, resource) || !slices.Contains(p.rule.Operations, admissionregistration.OperationType(q.Operation)) {
		t.Fatalf("policy %s does not cover %s on %s", test.Policy, q.Operation, resource)
	}
	old, oldName := fixtureObject(t, test.Input.OldObject, q.Namespace, p.kind)
	object, objectName := fixtureObject(t, test.Input.Object, q.Namespace, p.kind)
	name := q.Name
	if name == "" {
		name = objectName
		if object == nil {
			name = oldName
		}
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
	actor := &user.DefaultInfo{Name: q.UserInfo.Username, UID: q.UserInfo.UID, Groups: q.UserInfo.Groups, Extra: map[string][]string{}}
	for key, values := range q.UserInfo.Extra {
		actor.Extra[key] = values
	}
	attrs := admission.NewAttributesRecord(object, old, p.kind, q.Namespace, name, p.resource, q.SubResource,
		admission.Operation(q.Operation), options, false, actor)
	versioned, err := admission.NewVersionedAttributes(attrs, p.kind, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := admissioncel.CreateAdmissionRequest(attrs, metav1.GroupVersionResource(p.resource), metav1.GroupVersionKind(p.kind))
	if !evaluateConditions(t, p.match, versioned, request, nil, celconfig.RuntimeCELCostBudgetMatchConditions) {
		return "skip"
	}
	namespace := test.Input.NamespaceObject
	namespace.Name = q.Namespace
	inputs := admissioncel.OptionalVariableBindings{}
	if test.Input.Params != nil {
		inputs.VersionedParams = test.Input.Params
	}
	if !evaluateConditionsWithBindings(t, p.validate, versioned, request, admissioncel.CreateNamespaceObject(&namespace), celconfig.RuntimeCELCostBudget, inputs) {
		return "deny"
	}
	return "allow"
}

func fixtureObject(t *testing.T, raw json.RawMessage, namespace string, kind schema.GroupVersionKind) (runtime.Object, string) {
	t.Helper()
	var fields map[string]any
	if len(raw) > 0 {
		if err := kubejson.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("decode fixture object: %v", err)
		}
	}
	if fields == nil {
		return nil, ""
	}
	object := &unstructured.Unstructured{Object: fields}
	object.SetGroupVersionKind(kind)
	object.SetNamespace(namespace)
	return object, object.GetName()
}

func evaluateConditions(t *testing.T, evaluator admissioncel.ConditionEvaluator, attrs *admission.VersionedAttributes,
	request *admissionv1.AdmissionRequest, namespace *corev1.Namespace, budget int64,
) bool {
	t.Helper()
	return evaluateConditionsWithBindings(t, evaluator, attrs, request, namespace, budget, admissioncel.OptionalVariableBindings{})
}

func evaluateConditionsWithBindings(t *testing.T, evaluator admissioncel.ConditionEvaluator, attrs *admission.VersionedAttributes,
	request *admissionv1.AdmissionRequest, namespace *corev1.Namespace, budget int64, inputs admissioncel.OptionalVariableBindings,
) bool {
	t.Helper()
	results, _, err := evaluator.ForInput(t.Context(), attrs, request, inputs, namespace, budget)
	if err != nil {
		t.Fatalf("evaluate CEL: %v", err)
	}
	passed := true
	for _, result := range results {
		// A runtime error can deny a request under failurePolicy Fail. Require a
		// boolean from every expression so an evaluation error fails the test.
		if result.Error != nil {
			t.Fatalf("evaluate CEL expression %q: %v", result.ExpressionAccessor.GetExpression(), result.Error)
		}
		switch result.EvalResult {
		case celtypes.True:
		case celtypes.False:
			passed = false
		default:
			t.Fatalf("CEL expression %q returned %v instead of a boolean", result.ExpressionAccessor.GetExpression(), result.EvalResult)
		}
	}
	return passed
}

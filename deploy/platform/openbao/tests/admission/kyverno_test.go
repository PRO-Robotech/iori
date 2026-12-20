// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package admissiontest

import (
	"encoding/json"
	"os/exec"
	"reflect"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	reg "k8s.io/api/admissionregistration/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/admission"
	admissioncel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/mutating/patch"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/cel/environment"
)

// Evaluate the upstream chart's Pod with the same evaluators as kube-apiserver.
// The original Pod must be denied even if the mutating binding is unavailable.
func TestKyvernoPodGuards(t *testing.T) {
	var fixture struct {
		Pod                              core.Pod
		MutatingAdmissionPolicy          reg.MutatingAdmissionPolicy
		MutatingAdmissionPolicyBinding   reg.MutatingAdmissionPolicyBinding
		ValidatingAdmissionPolicy        reg.ValidatingAdmissionPolicy
		ValidatingAdmissionPolicyBinding reg.ValidatingAdmissionPolicyBinding
	}
	cmd := exec.Command("python3", "-B", "-c", `import sys, runpy, json
sys.path.insert(0, "scripts")
print(json.dumps(runpy.run_path("scripts/test-kind-state-ownership.py")["kyverno_guard_fixture"]()))`)
	cmd.Dir = "../../../../.."
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("render upstream Pod: %v\n%s", err, data)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	pod := &fixture.Pod
	m, v := fixture.MutatingAdmissionPolicy, fixture.ValidatingAdmissionPolicy
	mb, vb := fixture.MutatingAdmissionPolicyBinding.Spec, fixture.ValidatingAdmissionPolicyBinding.Spec
	selector := &meta.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "prt-kyverno"}}
	if mb.PolicyName != m.Name || vb.PolicyName != v.Name || mb.MatchResources == nil || vb.MatchResources == nil ||
		!reflect.DeepEqual(mb.MatchResources.NamespaceSelector, selector) || !reflect.DeepEqual(vb.MatchResources.NamespaceSelector, selector) ||
		!reflect.DeepEqual(vb.ValidationActions, []reg.ValidationAction{reg.Deny}) ||
		m.Spec.ReinvocationPolicy != reg.NeverReinvocationPolicy || len(m.Spec.Mutations) != 1 ||
		m.Spec.Mutations[0].PatchType != reg.PatchTypeJSONPatch || len(pod.Spec.InitContainers) != 2 ||
		pod.Spec.InitContainers[1].Name != "kyverno-pre" || pod.Namespace != "prt-kyverno" {
		t.Fatal("unexpected admission scope, binding or upstream template")
	}
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	validator := compilePolicy(t, env, v.Spec)
	matcher := compilePolicy(t, env, reg.ValidatingAdmissionPolicySpec{
		MatchConstraints: m.Spec.MatchConstraints, MatchConditions: m.Spec.MatchConditions, FailurePolicy: m.Spec.FailurePolicy,
		Validations: []reg.Validation{{Expression: "true"}},
	})
	expect := func(p compiledPolicy, obj *core.Pod, want string) {
		t.Helper()
		var s scenario
		s.Input.Request.Operation = admissionv1.Create
		s.Input.Request.Namespace = obj.Namespace
		var err error
		s.Input.Object, err = json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.evaluate(t, s); got != want {
			t.Fatalf("expected %s got %s for %s/%s", want, got, obj.Namespace, obj.Name)
		}
	}
	expect(validator, pod, "deny")
	expect(matcher, pod, "allow")
	compiler, err := admissioncel.NewCompositedCompiler(env)
	if err != nil {
		t.Fatal(err)
	}
	evaluator := compiler.CompileMutatingEvaluator(&patch.JSONPatchCondition{Expression: m.Spec.Mutations[0].JSONPatch.Expression},
		admissioncel.OptionalVariableDeclarations{HasPatchTypes: true}, environment.NewExpressions)
	scheme := runtime.NewScheme()
	if err := core.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kind, resource := core.SchemeGroupVersion.WithKind("Pod"), core.SchemeGroupVersion.WithResource("pods")
	attrs := admission.NewAttributesRecord(pod, nil, kind, pod.Namespace, pod.Name, resource, "", admission.Create, &meta.CreateOptions{}, false, nil)
	versioned := &admission.VersionedAttributes{Attributes: attrs, VersionedKind: kind, VersionedObject: admission.NewLazyObject(pod), VersionedOldObject: admission.NewLazyObject(nil)}
	result, err := patch.NewJSONPatcher(evaluator).Patch(t.Context(), patch.Request{MatchedResource: resource,
		VersionedAttributes: versioned, ObjectInterfaces: admission.NewObjectInterfacesFromScheme(scheme)}, celconfig.RuntimeCELCostBudget)
	if err != nil {
		t.Fatal(err)
	}
	admitted := result.(*core.Pod)
	expected := pod.DeepCopy()
	expected.Spec.InitContainers = expected.Spec.InitContainers[:1]
	if !reflect.DeepEqual(expected.Spec, admitted.Spec) {
		t.Fatal("unexpected change outside the legacy cleanup init")
	}
	expect(validator, admitted, "allow")
	expect(matcher, admitted, "skip")
	for _, change := range []func(*core.Pod){
		func(p *core.Pod) { p.Namespace = "prt-iori" },
		func(p *core.Pod) { p.Spec.ServiceAccountName = "different" },
	} {
		other := pod.DeepCopy()
		change(other)
		expect(matcher, other, "skip")
		expect(validator, other, "skip")
	}
	changed := pod.DeepCopy()
	changed.Spec.InitContainers[1].Image = "other"
	expect(matcher, changed, "skip")
	expect(validator, changed, "deny")
	changed = admitted.DeepCopy()
	changed.Spec.InitContainers[0].VolumeMounts[1].Name = "kube-api-access"
	expect(validator, changed, "deny")
}

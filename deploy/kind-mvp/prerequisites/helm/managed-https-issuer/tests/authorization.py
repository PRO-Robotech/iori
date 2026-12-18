#!/usr/bin/env python3
"""Render the chart and exercise its CEL through the pinned kube-apiserver library."""

from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest

import yaml


OWNER = "system:serviceaccount:prt-openbao:iori-managed-https-issuer-owner"
CM = "system:serviceaccount:prt-cert-manager:cert-manager"
IORI = "system:serviceaccount:prt-iori:iori-controller"
GC = "system:serviceaccount:kube-system:generic-garbage-collector"
NS_CONTROLLER = "system:serviceaccount:kube-system:namespace-controller"
TENANT = "system:serviceaccount:acc0123456789abcdefg:iap-0123456789abcdefg"
ACCOUNT = "acc0123456789abcdefg"
ROUTE = "iori-web-" + "a" * 32
ISSUER = "bao-" + ROUTE
ORIGIN = "https://openbao.prt-openbao.svc.cluster.local:8200"
NS_UID = "00000000-0000-4000-8000-000000000001"
UID = "00000000-0000-4000-8000-000000000002"
OTHER_UID = "00000000-0000-4000-8000-000000000003"
G_RBAC = "rbac.authorization.k8s.io"
G_CERT = "cert-manager.io"


def metadata(name, owner_kind="Deployment"):
    return {
        "name": name, "namespace": ACCOUNT, "uid": UID, "resourceVersion": "187",
        "annotations": {
            "iori.pro-robotech.io/route-namespace-uid": NS_UID,
            "iori.pro-robotech.io/route-issuer-attempt": OTHER_UID,
        },
        "ownerReferences": [{"apiVersion": "apps/v1", "kind": owner_kind,
                             "name": "ien-0123456789abcdefg", "uid": OTHER_UID}],
    }


def change(record, *path, value):
    result = deepcopy(record)
    field = result
    for key in path[:-1]:
        field = field[key]
    field[path[-1]] = value
    return result


def fixtures():
    role = {"metadata": metadata(ROUTE), "rules": [{
        "apiGroups": [""], "resources": ["serviceaccounts/token"],
        "resourceNames": [ROUTE], "verbs": ["create"],
    }]}
    binding = {"metadata": metadata(ROUTE),
               "roleRef": {"apiGroup": G_RBAC, "kind": "Role", "name": ROUTE},
               "subjects": [{"kind": "ServiceAccount", "namespace": "prt-cert-manager", "name": "cert-manager"}]}
    account = {"metadata": metadata(ROUTE), "automountServiceAccountToken": False}
    issuer = {"metadata": metadata(ISSUER), "spec": {"vault": {
        "server": ORIGIN, "namespace": "iori-managed-https", "caBundle": "cHVibGljLWNh",
        "path": "pki-managed-https/sign/" + ACCOUNT + "-" + ROUTE,
        "auth": {"kubernetes": {"mountPath": "/v1/auth/k8s-managed-https", "role": ISSUER,
                                "serviceAccountRef": {"name": ROUTE}}},
    }}}
    token = {"spec": {"audiences": ["vault://" + ACCOUNT + "/" + ISSUER, ORIGIN], "expirationSeconds": 600}}
    owner_token = {"spec": {"audiences": ["iori://kind/iori-managed-https-issuer-owner"],
                            "expirationSeconds": 600, "boundObjectRef": {
                                "apiVersion": "v1", "kind": "Pod",
                                "name": "iori-managed-https-issuer-owner-pod", "uid": UID,
                            }}}
    issuer_ref = {"kind": "Issuer", "group": G_CERT, "name": ISSUER}
    certificate = {"metadata": {"name": ROUTE + "-tls"}, "spec": {
        "issuerRef": issuer_ref, "secretName": ROUTE + "-tls", "dnsNames": [ROUTE + ".prt-envoy.svc.cluster.local"],
    }}
    cert_request = {"metadata": {"name": "signed-request", "ownerReferences": [
        {"apiVersion": G_CERT + "/v1", "kind": "Certificate", "name": ROUTE + "-tls", "uid": UID}]},
        "spec": {"issuerRef": issuer_ref}}
    legacy_secret = {"metadata": {"name": "legacy", "annotations": {"kubernetes.io/service-account.name": ROUTE}},
                     "type": "kubernetes.io/service-account-token"}
    pod = {"metadata": {"name": "ordinary"}, "spec": {"serviceAccountName": "iap-0123456789abcdefg"}}
    opts = {"preconditions": {"uid": UID, "resourceVersion": "187"}}

    def case(description, resource, actor, obj, allow, *, group="", namespace=ACCOUNT,
             operation="CREATE", old=None, options=None, subresource="", name=None, groups=None, ns_uid=NS_UID):
        return {
            "description": description, "want": allow,
            "request": {"resource": {"group": group, "version": "v1", "resource": resource},
                        "operation": operation, "namespace": namespace, "subResource": subresource,
                        "name": name if name is not None else (obj or old or {}).get("metadata", {}).get("name", ""),
                        "userInfo": {"username": actor, "groups": groups or []}, "options": options},
            "object": obj, "old": old, "namespaceUid": ns_uid,
        }

    for resource, group, obj in (("serviceaccounts", "", account), ("roles", G_RBAC, role),
                                 ("rolebindings", G_RBAC, binding), ("issuers", G_CERT, issuer)):
        yield case(f"owner creates exact {resource}", resource, OWNER, obj, True, group=group)
        yield case(f"tenant cannot precreate {resource}", resource, TENANT, obj, False, group=group)
        yield case(f"owner has no arbitrary {resource} CREATE", resource, OWNER,
                   change(obj, "metadata", "name", value="other"), False, group=group)
        yield case(f"owner cannot update {resource}", resource, OWNER, obj, False,
                   group=group, old=obj, operation="UPDATE")
        yield case(f"tenant cannot update {resource}", resource, TENANT, obj, False,
                   group=group, old=obj, operation="UPDATE")
        yield case(f"owner deletes pinned {resource}", resource, OWNER, None, True,
                   group=group, old=obj, operation="DELETE", options=opts)
        yield case(f"owner cannot delete new lifetime of {resource}", resource, OWNER, None, False,
                   group=group, old=obj, operation="DELETE",
                   options=change(opts, "preconditions", "uid", value=OTHER_UID))
        yield case(f"owner DELETE needs resourceVersion for {resource}", resource, OWNER, None, False,
                   group=group, old=obj, operation="DELETE", options={"preconditions": {"uid": UID}})
        yield case(f"garbage collector deletes {resource}", resource, GC, None, True,
                   group=group, old=obj, operation="DELETE")
        yield case(f"namespace controller removes {resource}", resource, NS_CONTROLLER, None, True,
                   group=group, old=obj, operation="DELETE")
        yield case(f"tenant cannot delete {resource}", resource, TENANT, None, False,
                   group=group, old=obj, operation="DELETE", options=opts)

    yield case("account cannot outlive its namespace", "serviceaccounts", OWNER, account, False, ns_uid=OTHER_UID)
    yield case("account requires Pod token automount=false", "serviceaccounts", OWNER,
               change(account, "automountServiceAccountToken", value=True), False)
    yield case("system ServiceAccount stays independent", "serviceaccounts", "platform-admin",
               {"metadata": {"name": "openbao"}}, True, namespace="prt-openbao")
    yield case("administrator role cannot be escalated", "roles", OWNER,
               change(role, "rules", 0, "resources", value=["*"]), False, group=G_RBAC)
    yield case("token permission cannot use a different identity", "roles", OWNER,
               change(role, "rules", 0, "resourceNames", value=["other"]), False, group=G_RBAC)
    yield case("owner cannot bind the route Role to a tenant", "rolebindings", OWNER,
               change(binding, "subjects", 0, "name", value="tenant"), False, group=G_RBAC)
    yield case("tenant cannot alias the managed Role in a RoleBinding", "rolebindings", TENANT,
               change(binding, "metadata", "name", value="alias"), False, group=G_RBAC)
    yield case("tenant cannot attach a route ServiceAccount to another Role", "rolebindings", TENANT,
               {"metadata": {"name": "other"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
                "subjects": [{"kind": "ServiceAccount", "name": ROUTE, "namespace": ACCOUNT}]}, False, group=G_RBAC)
    yield case("ordinary RoleBinding is unchanged", "rolebindings", TENANT,
               {"metadata": {"name": "other"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
                "subjects": [{"kind": "ServiceAccount", "name": "application", "namespace": ACCOUNT}]}, True, group=G_RBAC)
    for field, value in (("namespace", "other"), ("path", "pki-root/sign/other"), ("server", "https://other.example"),
                         ("serverName", "other.example"), ("caBundle", ""), ("caBundleSecretRef", {"name": "other"})):
        yield case(f"vault denies alternative {field}", "issuers", OWNER,
                   change(issuer, "spec", "vault", field, value=value), False, group=G_CERT)
    yield case("issuer denies token Secret authentication", "issuers", OWNER,
               change(issuer, "spec", "vault", "auth", "tokenSecretRef", value={"name": "other"}), False, group=G_CERT)
    yield case("issuer denies additional token audience", "issuers", OWNER,
               change(issuer, "spec", "vault", "auth", "kubernetes", "serviceAccountRef", "audiences", value=["extra"]),
               False, group=G_CERT)
    yield case("tenant issuer cannot use managed identity under another name", "issuers", TENANT,
               change(issuer, "metadata", "name", value="other"), False, group=G_CERT)
    yield case("ClusterIssuer cannot use a route signing identity", "clusterissuers", OWNER,
               issuer, False, group=G_CERT, namespace="")
    yield case("ClusterIssuer cannot reuse a reserved name", "clusterissuers", "platform-admin",
               {"metadata": {"name": ISSUER}, "spec": {"selfSigned": {}}}, False, group=G_CERT, namespace="")
    yield case("cert-manager reports issuer status", "issuers", CM, issuer, True,
               group=G_CERT, old=issuer, operation="UPDATE", subresource="status")
    yield case("tenant cannot forge issuer status", "issuers", TENANT, issuer, False,
               group=G_CERT, old=issuer, operation="UPDATE", subresource="status")
    yield case("cert-manager requests its exact token", "serviceaccounts", CM, token, True, subresource="token", name=ROUTE)
    yield case("tenant cannot request the token even with matching audiences", "serviceaccounts", TENANT, token, False,
               subresource="token", name=ROUTE)
    yield case("token cannot use another route audience", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=[ORIGIN, "vault://" + ACCOUNT + "/other"]), False,
               subresource="token", name=ROUTE)
    yield case("token cannot carry additional authorities", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=[*token["spec"]["audiences"], "kubernetes"]), False,
               subresource="token", name=ROUTE)
    yield case("token cannot omit the Vault server", "serviceaccounts", CM,
               change(token, "spec", "audiences", value=token["spec"]["audiences"][:1]), False,
               subresource="token", name=ROUTE)
    yield case("route cannot use the owner token window", "serviceaccounts", "system:node:iori-worker",
               owner_token, False, subresource="token", name=ROUTE, groups=["system:nodes"])
    yield case("cert-manager cannot bind the route token to an object", "serviceaccounts", CM,
               change(token, "spec", "boundObjectRef", value=owner_token["spec"]["boundObjectRef"]), False,
               subresource="token", name=ROUTE)
    yield case("cert-manager cannot request an empty object binding", "serviceaccounts", CM,
               change(token, "spec", "boundObjectRef", value={}), False, subresource="token", name=ROUTE)
    yield case("token cannot request extra attestations", "serviceaccounts", CM,
               change(token, "spec", "attestations", value={"example.test/extra": ["value"]}), False,
               subresource="token", name=ROUTE)
    yield case("token cannot extend its lifetime", "serviceaccounts", CM,
               change(token, "spec", "expirationSeconds", value=3600), False, subresource="token", name=ROUTE)
    yield case("unrelated token requests remain in their existing lane", "serviceaccounts", IORI,
               token, True, subresource="token", name="iori-controller", namespace="prt-iori")
    yield case("kubelet projects the Pod-bound owner token", "serviceaccounts", "system:node:iori-worker", owner_token, True,
               namespace="prt-openbao", subresource="token", name="iori-managed-https-issuer-owner", groups=["system:nodes"])
    yield case("ordinary caller cannot mint owner's token", "serviceaccounts", TENANT, owner_token, False,
               namespace="prt-openbao", subresource="token", name="iori-managed-https-issuer-owner")
    yield case("tenant Pod cannot use the route ServiceAccount", "pods", TENANT,
               change(pod, "spec", "serviceAccountName", value=ROUTE), False)
    yield case("deprecated Pod ServiceAccount alias is guarded", "pods", TENANT,
               change(pod, "spec", "serviceAccount", value=ROUTE), False)
    yield case("ordinary workload Pod remains authorized by its normal policy", "pods", IORI, pod, True)
    yield case("legacy token cannot reference route ServiceAccount", "secrets", TENANT, legacy_secret, False)
    yield case("legacy token cannot reference owner ServiceAccount", "secrets", TENANT,
               change(legacy_secret, "metadata", "annotations", "kubernetes.io/service-account.name",
                      value="iori-managed-https-issuer-owner"), False, namespace="prt-openbao")
    yield case("namespace controller may remove a preexisting legacy token", "secrets", NS_CONTROLLER, None, True,
               old=legacy_secret, operation="DELETE")
    yield case("cert-manager TLS Secret remains valid", "secrets", CM,
               {"metadata": {"name": ROUTE + "-tls"}, "type": "kubernetes.io/tls"}, True)
    yield case("assignment controller creates managed Certificate", "certificates", IORI, certificate, True, group=G_CERT)
    yield case("tenant cannot ask cert-manager to sign the route", "certificates", TENANT, certificate, False, group=G_CERT)
    yield case("manual CertificateRequest cannot call managed issuer", "certificaterequests", TENANT,
               cert_request, False, group=G_CERT)
    yield case("cert-manager creates the corresponding CertificateRequest", "certificaterequests", CM,
               cert_request, True, group=G_CERT)


class AuthorizationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        runtime = runpy.run_path(str(Path(__file__).with_name("runtime.py")))
        rendered = runtime["render"]()
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        cls.objects = [obj for obj in yaml.safe_load_all(rendered.stdout) if obj]

    def test_owner_rbac_is_closed(self):
        owner_name = OWNER.rsplit(":", 1)[1]
        objects = [obj for obj in self.objects if obj["metadata"]["name"] == owner_name]
        account = next(obj for obj in objects if obj["kind"] == "ServiceAccount")
        self.assertEqual(account["metadata"]["namespace"], "prt-openbao")
        self.assertIs(account["automountServiceAccountToken"], False)
        role = next(obj for obj in objects if obj["kind"] == "ClusterRole")
        expected = {"namespaces": {"get"}, "deployments": {"get"}, "serviceaccounts": {"get", "create", "delete"},
                    "roles": {"get", "create", "delete", "bind", "escalate"}, "rolebindings": {"get", "create", "delete"},
                    "issuers": {"get", "create", "delete"}}
        self.assertEqual({res: set(rule["verbs"]) for rule in role["rules"] for res in rule["resources"]}, expected)
        binding = next(obj for obj in objects if obj["kind"] == "ClusterRoleBinding")
        self.assertEqual(binding["roleRef"], {"kind": "ClusterRole", "name": owner_name, "apiGroup": G_RBAC})
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "namespace": "prt-openbao", "name": owner_name}])

    def test_rendered_policy_with_pinned_api_server_cel(self):
        policies = [obj for obj in self.objects if obj["kind"] == "ValidatingAdmissionPolicy"]
        bindings = {obj["spec"]["policyName"]: obj["spec"]["validationActions"]
                    for obj in self.objects if obj["kind"] == "ValidatingAdmissionPolicyBinding"}
        self.assertEqual(set(bindings), {policy["metadata"]["name"] for policy in policies})
        self.assertTrue(all(bindings[name] == ["Deny"] for name in bindings))
        self.assertTrue(all(policy["spec"]["failurePolicy"] == "Fail" for policy in policies))
        cases = list(fixtures())
        self.assertTrue(policies and cases)
        self.assertEqual(len({c["description"] for c in cases}), len(cases))
        decisions = len(cases) + sum(case["request"]["subResource"] == "token" for case in cases)
        with TemporaryDirectory(prefix="iori-issuer-cel-") as directory:
            root = Path(directory)
            root.joinpath("go.mod").write_text(
                "module iori.test/managed-https-issuer\n\ngo 1.26.0\n\nrequire k8s.io/apiserver v0.37.0\n",
                encoding="utf-8",
            )
            root.joinpath("main.go").write_text(CEL_FIXTURE, encoding="utf-8")
            result = subprocess.run(
                ["go", "run", "-mod=mod", "-p", "2", "."], cwd=root,
                input=json.dumps({"policies": policies, "cases": cases}), text=True,
                capture_output=True, timeout=180, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), f"{len(policies)} policies, {decisions} decisions")

    def test_acceptance_matches_policy_specs_from_the_chart(self):
        acceptance_file = Path(__file__).resolve().parents[5] / "iori/tests/accept_openbao_kind.py"
        acceptance = runpy.run_path(str(acceptance_file))
        digest = acceptance["managed_https_issuer_admission_digest"]
        self.assertEqual({obj["metadata"]["name"]: digest(obj["spec"]) for obj in self.objects
                          if obj["kind"] == "ValidatingAdmissionPolicy"},
                         acceptance["MANAGED_HTTPS_ISSUER_POLICY_DIGESTS"])


CEL_FIXTURE = r'''
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "io"
    "os"
    "slices"

    "github.com/google/cel-go/cel"
    "github.com/google/cel-go/common/types"
    admissionv1 "k8s.io/api/admission/v1"
    policyv1 "k8s.io/api/admissionregistration/v1"
    authv1 "k8s.io/api/authentication/v1"
    corev1 "k8s.io/api/core/v1"
    metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
    "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
    "k8s.io/apimachinery/pkg/runtime"
    ktypes "k8s.io/apimachinery/pkg/types"
    kjson "k8s.io/apimachinery/pkg/util/json"
    "k8s.io/apimachinery/pkg/util/version"
    "k8s.io/apiserver/pkg/admission"
    kcel "k8s.io/apiserver/pkg/admission/plugin/cel"
    celconfig "k8s.io/apiserver/pkg/apis/cel"
    "k8s.io/apiserver/pkg/cel/environment"
)

type expression struct{ name, expr string; returns []*cel.Type }
func (e expression) GetName() string { return e.name }
func (e expression) GetExpression() string { return e.expr }
func (e expression) ReturnTypes() []*cel.Type { return e.returns }

type fixture struct {
    Description string `json:"description"`
    Request admissionv1.AdmissionRequest `json:"request"`
    Object map[string]any `json:"object"`
    Old map[string]any `json:"old"`
    NamespaceUID string `json:"namespaceUid"`
    Want bool `json:"want"`
    Wire bool `json:"-"`
}

type policy struct {
    source policyv1.ValidatingAdmissionPolicy
    match, validate kcel.ConditionEvaluator
}

func main() {
    if err := run(); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
}

func run() error {
    var input struct {
        Policies []policyv1.ValidatingAdmissionPolicy `json:"policies"`
        Cases []fixture `json:"cases"`
    }
    data, err := io.ReadAll(os.Stdin)
    if err != nil { return err }
    if err := kjson.Unmarshal(data, &input); err != nil { return err }
    if len(input.Policies) == 0 || len(input.Cases) == 0 { return fmt.Errorf("empty policy or case inventory") }
    var policies []policy
    for _, item := range input.Policies {
        p, err := compile(item)
        if err != nil { return fmt.Errorf("%s: %w", item.Name, err) }
        policies = append(policies, p)
    }
    failures, decisions := 0, 0
    for _, f := range input.Cases {
        if f.Description == "" || f.Request.Resource.Resource == "" || f.Request.Operation == "" || f.Request.UserInfo.Username == "" {
            return fmt.Errorf("incomplete fixture: %s", f.Description)
        }
        check := func(f fixture) {
            decisions++
            allow, err := evaluate(policies, f)
            if err != nil || allow != f.Want {
                fmt.Fprintf(os.Stderr, "%s: allowed=%t, want %t, err=%v\n", f.Description, allow, f.Want, err)
                failures++
            }
        }
        check(f)
        if f.Request.SubResource == "token" {
            f.Wire = true
            f.Description += " (wire)"
            check(f)
        }
    }
    if failures > 0 { return fmt.Errorf("%d of %d decisions failed", failures, decisions) }
    fmt.Printf("%d policies, %d decisions\n", len(policies), decisions)
    return nil
}

func compile(item policyv1.ValidatingAdmissionPolicy) (policy, error) {
    compiler, err := kcel.NewCompositedCompiler(environment.MustBaseEnvSet(version.MajorMinor(1, 37)))
    if err != nil { return policy{}, err }
    optional := kcel.OptionalVariableDeclarations{}
    for _, v := range item.Spec.Variables {
        result := compiler.CompileAndStoreVariable(expression{v.Name, v.Expression, []*cel.Type{cel.AnyType}}, optional, environment.NewExpressions)
        if result.Error != nil { return policy{}, result.Error }
    }
    var conditions, validations []kcel.ExpressionAccessor
    for _, c := range item.Spec.MatchConditions { conditions = append(conditions, expression{c.Name, c.Expression, []*cel.Type{cel.BoolType}}) }
    for _, v := range item.Spec.Validations { validations = append(validations, expression{v.Message, v.Expression, []*cel.Type{cel.BoolType}}) }
    match := compiler.CompileCondition(conditions, optional, environment.NewExpressions)
    verify := compiler.CompileCondition(validations, optional, environment.NewExpressions)
    if errs := append(match.CompilationErrors(), verify.CompilationErrors()...); len(errs) != 0 { return policy{}, fmt.Errorf("%v", errs) }
    return policy{item, match, verify}, nil
}

func evaluate(policies []policy, f fixture) (bool, error) {
    request := &f.Request
    if request.Operation == admissionv1.Delete && len(request.Options.Raw) != 0 {
        var options metav1.DeleteOptions
        if err := json.Unmarshal(request.Options.Raw, &options); err != nil { return false, err }
        request.Options = runtime.RawExtension{Object: &options}
    }
    // The token subresource reaches admission as a typed authentication/v1
    // object. Preserve its JSON nulls when converting it for CEL evaluation.
    var token *authv1.TokenRequest
    if request.Resource.Resource == "serviceaccounts" && request.SubResource == "token" {
        raw, err := json.Marshal(f.Object)
        if err != nil { return false, err }
        token = new(authv1.TokenRequest)
        if err := json.Unmarshal(raw, token); err != nil { return false, err }
        if f.Wire {
            raw, err = json.Marshal(token)
            if err != nil { return false, err }
            f.Object = nil
            if err := kjson.Unmarshal(raw, &f.Object); err != nil { return false, err }
            token = nil
        }
    }
    object := func(value map[string]any) admission.LazyObject {
        if token != nil && value != nil { return admission.NewLazyObject(token) }
        if value == nil { return admission.NewLazyObject(nil) }
        return admission.NewLazyObject(&unstructured.Unstructured{Object: value})
    }
    attrs := &admission.VersionedAttributes{VersionedObject: object(f.Object), VersionedOldObject: object(f.Old)}
    var namespace *corev1.Namespace
    if request.Namespace != "" {
        namespace = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: request.Namespace, UID: ktypes.UID(f.NamespaceUID)}}
    }
    for _, p := range policies {
        if !matchesResource(p.source.Spec.MatchConstraints.ResourceRules, request) { continue }
        match, err := result(p.match, attrs, request, namespace)
        if err != nil { return false, fmt.Errorf("%s match: %w", p.source.Name, err) }
        if !match { continue }
        ok, err := result(p.validate, attrs, request, namespace)
        if err != nil { return false, fmt.Errorf("%s validation: %w", p.source.Name, err) }
        if !ok { return false, nil }
    }
    return true, nil
}

func matchesResource(rules []policyv1.NamedRuleWithOperations, r *admissionv1.AdmissionRequest) bool {
    resource := r.Resource.Resource
    if r.SubResource != "" { resource += "/" + r.SubResource }
    for _, rule := range rules {
        if slices.Contains(rule.APIGroups, r.Resource.Group) && slices.Contains(rule.APIVersions, r.Resource.Version) &&
            slices.Contains(rule.Resources, resource) && slices.Contains(rule.Operations, policyv1.OperationType(r.Operation)) &&
            (rule.Scope == nil || *rule.Scope != policyv1.NamespacedScope || r.Namespace != "") {
            return true
        }
    }
    return false
}

func result(filter kcel.ConditionEvaluator, attrs *admission.VersionedAttributes, request *admissionv1.AdmissionRequest, ns *corev1.Namespace) (bool, error) {
    decisions, _, err := filter.ForInput(context.Background(), attrs, request, kcel.OptionalVariableBindings{}, ns, celconfig.RuntimeCELCostBudget)
    if err != nil { return false, err }
    allow := true
    for _, d := range decisions {
        if d.Error != nil { return false, d.Error }
        if d.EvalResult != types.True { allow = false }
    }
    return allow, nil
}
'''


if __name__ == "__main__":
    unittest.main()

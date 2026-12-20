// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	cnpgKindFenceRBAC        = "rbac.authorization.k8s.io/v1"
	cnpgKindFenceKyvernoRole = "iori-kyverno:admission-controller"
	cnpgKindFenceWriterRole  = "iori-cnpg-native-writer"
)

func (r cnpgKindFenceReader) checkDependencies(ctx context.Context, query CNPGWriterGuardFenceQuery) (cnpgKindFenceSnapshot, WriterIdentity, error) {
	var snapshot cnpgKindFenceSnapshot
	var qualifier WriterIdentity
	iorins, err := r.activeNamespace(ctx, "prt-iori")
	if err != nil {
		return snapshot, qualifier, err
	}
	snapshot.ioriNamespaceUID = iorins
	ns, err := r.activeNamespace(ctx, cnpgInfrastructureNamespace)
	if err != nil || ns != query.Namespace.NamespaceUID {
		return snapshot, qualifier, fmt.Errorf("CNPG writer fence infrastructure namespace: %w", dborderowner.ErrDenied)
	}
	_, writer, err := r.object(ctx, "/api/v1/namespaces/prt-iori/serviceaccounts", "v1", "ServiceAccount", "prt-iori", "iori-controller")
	if err != nil || writer.uid != query.Writer.UID {
		return snapshot, qualifier, fmt.Errorf("CNPG writer fence writer identity: %w", dborderowner.ErrDenied)
	}
	_, actor, err := r.object(ctx, "/api/v1/namespaces/prt-cnpg/serviceaccounts", "v1", "ServiceAccount", cnpgInfrastructureNamespace, CNPGQualificationActorName)
	if err != nil || actor.uid == writer.uid || actor.uid == ns {
		return snapshot, qualifier, fmt.Errorf("CNPG writer fence qualifier identity: %w", dborderowner.ErrDenied)
	}
	snapshot.writerRoleUID, snapshot.writerBindingUID, err = r.writerAuthorization(ctx)
	if err != nil {
		return snapshot, qualifier, err
	}
	snapshot.writerUID, snapshot.qualifierUID = writer.uid, actor.uid
	qualifier = WriterIdentity{Username: CNPGQualificationActorUsername, UID: actor.uid}
	snapshot.serviceUID, err = r.admissionService(ctx)
	if err != nil {
		return snapshot, qualifier, err
	}
	if err := r.confirmNativeRoute(ctx); err != nil {
		return snapshot, qualifier, err
	}
	for i, resource := range [3]string{"clusters", "databases", "databaseroles"} {
		snapshot.crdUIDs[i], err = r.confirmSchema(ctx, resource)
		if err != nil {
			return snapshot, qualifier, err
		}
	}
	if err := r.confirmKyvernoRoles(ctx); err != nil {
		return snapshot, qualifier, err
	}
	return snapshot, qualifier, nil
}

func (r cnpgKindFenceReader) writerAuthorization(ctx context.Context) (string, string, error) {
	const base = "/apis/" + cnpgKindFenceRBAC + "/namespaces/" + cnpgInfrastructureNamespace
	raw, role, err := r.object(ctx, base+"/roles", cnpgKindFenceRBAC, "Role", cnpgInfrastructureNamespace, cnpgKindFenceWriterRole)
	if err != nil {
		return "", "", err
	}
	rules, _ := jsonObject(raw)["rules"].([]any)
	if len(rules) != 1 {
		return "", "", dborderowner.ErrDenied
	}
	rule, _ := rules[0].(map[string]any)
	resources, _ := rule["resources"].([]any)
	if !fields(rule, "apiGroups", "resources", "verbs") || !exactCNPGWriterGuardString(rule["apiGroups"], cnpgGroup) ||
		!exactCNPGWriterGuardString(rule["verbs"], "create") || len(resources) != 3 ||
		!slices.Contains(resources, any("clusters")) || !slices.Contains(resources, any("databases")) || !slices.Contains(resources, any("databaseroles")) {
		return "", "", dborderowner.ErrDenied
	}
	raw, binding, err := r.object(ctx, base+"/rolebindings", cnpgKindFenceRBAC, "RoleBinding", cnpgInfrastructureNamespace, cnpgKindFenceWriterRole)
	if err != nil {
		return "", "", err
	}
	if !cnpgKindFenceExactRoleBinding(jsonObject(raw), "Role", cnpgKindFenceWriterRole, "prt-iori", "iori-controller") {
		return "", "", dborderowner.ErrDenied
	}
	return role.uid, binding.uid, nil
}

func cnpgKindFenceExactRoleBinding(body map[string]any, kind, role, namespace, name string) bool {
	ref, _ := body["roleRef"].(map[string]any)
	subjects, _ := body["subjects"].([]any)
	if ref["apiGroup"] != "rbac.authorization.k8s.io" || ref["kind"] != kind || ref["name"] != role || len(subjects) != 1 {
		return false
	}
	subject, _ := subjects[0].(map[string]any)
	return subject["kind"] == "ServiceAccount" && subject["name"] == name && subject["namespace"] == namespace && emptyString(subject["apiGroup"])
}

func (r cnpgKindFenceReader) activeNamespace(ctx context.Context, name string) (string, error) {
	raw, meta, err := r.object(ctx, "/api/v1/namespaces", "v1", "Namespace", "", name)
	if err != nil {
		return "", err
	}
	object := jsonObject(raw)
	metadata, _ := object["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	status, _ := object["status"].(map[string]any)
	if labels["kubernetes.io/metadata.name"] != name || status["phase"] != "Active" {
		return "", dborderowner.ErrDenied
	}
	return meta.uid, nil
}

func (r cnpgKindFenceReader) admissionService(ctx context.Context) (string, error) {
	raw, meta, err := r.object(ctx, "/api/v1/namespaces/prt-iori/services", "v1", "Service", "prt-iori", cnpgKindWriterFenceService)
	if err != nil {
		return "", err
	}
	spec, _ := jsonObject(raw)["spec"].(map[string]any)
	selector, _ := spec["selector"].(map[string]any)
	ports, _ := spec["ports"].([]any)
	if spec["type"] != "ClusterIP" || !emptyString(spec["externalName"]) || spec["clusterIP"] == "None" || emptyString(spec["clusterIP"]) ||
		spec["publishNotReadyAddresses"] != true || len(selector) != 2 ||
		selector["app.kubernetes.io/name"] != "iori-controller" || selector["app.kubernetes.io/instance"] != "iori-controller" {
		return "", fmt.Errorf("CNPG writer fence admission Service selector: %w", dborderowner.ErrDenied)
	}
	for _, value := range ports {
		port, _ := value.(map[string]any)
		if port["port"] == json.Number("443") && port["protocol"] == "TCP" && port["name"] == "https" && port["targetPort"] == "native-create" {
			return meta.uid, nil
		}
	}
	return "", fmt.Errorf("CNPG writer fence admission Service port: %w", dborderowner.ErrDenied)
}

func (r cnpgKindFenceReader) confirmNativeRoute(ctx context.Context) error {
	const name = "v1." + cnpgGroup
	raw, code, err := r.exchange(ctx, http.MethodGet, "/apis/apiregistration.k8s.io/v1/apiservices/"+name, nil)
	if err != nil {
		return err
	}
	body := jsonObject(raw)
	switch code {
	case http.StatusNotFound:
		details, _ := body["details"].(map[string]any)
		if body["apiVersion"] == "v1" && body["kind"] == "Status" && body["status"] == "Failure" && body["reason"] == "NotFound" &&
			body["code"] == json.Number("404") && details["name"] == name && details["kind"] == "apiservices" && details["group"] == "apiregistration.k8s.io" {
			return nil
		}
	case http.StatusOK:
		meta, _ := body["metadata"].(map[string]any)
		spec, _ := body["spec"].(map[string]any)
		if body["apiVersion"] == "apiregistration.k8s.io/v1" && body["kind"] == "APIService" && meta["name"] == name &&
			meta["deletionTimestamp"] == nil && spec["group"] == cnpgGroup && spec["version"] == "v1" && spec["service"] == nil {
			return nil
		}
	}
	return fmt.Errorf("CNPG writer fence API route is not the local CRD API: %w", dborderowner.ErrDenied)
}

func (r cnpgKindFenceReader) confirmSchema(ctx context.Context, resource string) (string, error) {
	raw, metadata, err := r.object(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
		"apiextensions.k8s.io/v1", "CustomResourceDefinition", "", resource+"."+cnpgGroup)
	if err != nil {
		return "", err
	}
	spec, _ := jsonObject(raw)["spec"].(map[string]any)
	names, _ := spec["names"].(map[string]any)
	versions, _ := spec["versions"].([]any)
	if names["plural"] != resource || spec["group"] != cnpgGroup || spec["scope"] != "Namespaced" || len(versions) != 1 {
		return "", fmt.Errorf("CNPG writer fence CRD scope or versions: %w", dborderowner.ErrDenied)
	}
	version, _ := versions[0].(map[string]any)
	if version["name"] != "v1" || version["served"] != true || version["storage"] != true {
		return "", fmt.Errorf("CNPG writer fence CRD version: %w", dborderowner.ErrDenied)
	}
	return metadata.uid, nil
}

func (r cnpgKindFenceReader) confirmKyvernoRoles(ctx context.Context) error {
	// Check the composed roles as well as the core; the KCM aggregation
	// controller may not yet have propagated a tightened source role.
	const base = "/apis/" + cnpgKindFenceRBAC
	for _, role := range []string{cnpgKindFenceKyvernoRole, cnpgKindFenceKyvernoRole + ":core", "view"} {
		raw, _, err := r.object(ctx, base+"/clusterroles", cnpgKindFenceRBAC, "ClusterRole", "", role)
		if err != nil {
			return err
		}
		rules, _ := jsonObject(raw)["rules"].([]any)
		if len(rules) == 0 || unsafeCNPGKindFenceRules(rules) {
			return fmt.Errorf("CNPG writer fence Kyverno role %s can change protected authority: %w", role, dborderowner.ErrDenied)
		}
	}
	for _, binding := range []struct{ name, role string }{{cnpgKindFenceKyvernoRole, cnpgKindFenceKyvernoRole}, {cnpgKindFenceKyvernoRole + ":view", "view"}} {
		raw, _, err := r.object(ctx, base+"/clusterrolebindings", cnpgKindFenceRBAC, "ClusterRoleBinding", "", binding.name)
		if err != nil {
			return err
		}
		if !cnpgKindFenceExactRoleBinding(jsonObject(raw), "ClusterRole", binding.role, "prt-kyverno", "kyverno-admission-controller") {
			return dborderowner.ErrDenied
		}
	}
	return nil
}

func unsafeCNPGKindFenceRules(rules []any) bool {
	for _, value := range rules {
		rule, ok := value.(map[string]any)
		verbs, _ := rule["verbs"].([]any)
		if !ok || len(verbs) == 0 || slices.Contains(verbs, any("impersonate")) {
			return true
		}
		mutable := slices.ContainsFunc(verbs, func(verb any) bool {
			return verb != "get" && verb != "list" && verb != "watch"
		})
		if !mutable {
			continue
		}
		groups, _ := rule["apiGroups"].([]any)
		resources, _ := rule["resources"].([]any)
		if slices.Contains(groups, any("*")) || slices.Contains(groups, any("admissionregistration.k8s.io")) {
			if slices.ContainsFunc(resources, func(resource any) bool {
				s, _ := resource.(string)
				return s == "*" || s == "validatingadmissionpolicies" || s == "validatingadmissionpolicybindings" ||
					s == "mutatingadmissionpolicies" || s == "mutatingadmissionpolicybindings"
			}) {
				return true
			}
		}
		if slices.Contains(groups, any("*")) || slices.Contains(groups, any("rbac.authorization.k8s.io")) {
			if slices.ContainsFunc(resources, func(resource any) bool {
				s, _ := resource.(string)
				return s == "*" || s == "clusterroles" || s == "clusterrolebindings"
			}) {
				return true
			}
		}
		// Impersonation is also expressed by the wildcard verb.
		if slices.Contains(verbs, any("*")) && (slices.Contains(groups, any("*")) ||
			slices.Contains(groups, any(""))) && slices.ContainsFunc(resources, func(resource any) bool {
			s, _ := resource.(string)
			return s == "*" || strings.HasPrefix(s, "serviceaccounts") || s == "users" || s == "groups"
		}) {
			return true
		}
	}
	return false
}

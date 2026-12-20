// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	CNPGQualificationActorName     = "iori-cnpg-qualification-capture"
	CNPGQualificationActorUsername = "system:serviceaccount:prt-cnpg:" + CNPGQualificationActorName
	CNPGQualificationProfile       = "iori-cnpg-qualification-profile"
	CNPGQualificationProbeName     = "iori-000000000000000000000000-pg-application"
	CNPGQualificationProbePrefix   = "iori-db-qualify-enroll-v1-"
	CNPGQualificationProbeDenial   = "CNPG qualification enrollment probe "
	CNPGQualificationAccessPolicy  = "iori-managed-cnpg-qualification-activation"
	CNPGQualificationAccessDenial  = "CNPG qualification activation requires the original closed binding and one enrolled actor"
	cnpgQualificationGUID          = `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`
)

// CNPGQualificationGuardName pins the guard and audit annotation to the
// native namespace and ServiceAccount lifetimes.
func CNPGQualificationGuardName(namespaceUID, actorUID string) string {
	name, _, _ := strings.Cut(cnpgQualificationGuardMarker(namespaceUID, actorUID), "/")
	return name
}

// CNPGManagedQualificationPolicySpec describes the exact managed guard. The
// admitted writer has a deliberately denied dry-run probe before the qualifier
// receives RBAC access. The probe's request nonce appears in the native denial.
func CNPGManagedQualificationPolicySpec(namespaceUID string, actor WriterIdentity) (map[string]any, error) {
	if !jwsv1.ValidJTI(namespaceUID) || !jwsv1.ValidJTI(actor.UID) || actor.UID == namespaceUID || actor.Username != CNPGQualificationActorUsername {
		return nil, dborderowner.ErrInvalid
	}
	probe := strings.Join([]string{
		"request.userInfo.username == '" + cnpgInstallationWriter + "'", "request.operation == 'CREATE'", "has(request.dryRun)", "request.dryRun == true",
		"request.namespace == 'prt-cnpg'", "request.resource.group == 'postgresql.cnpg.io'", "request.resource.version == 'v1'",
		"request.resource.resource == 'databases'", "request.name == '" + CNPGQualificationProbeName + "'",
		"has(request.options)", "has(request.options.fieldManager)",
		"request.options.fieldManager.matches('^" + CNPGQualificationProbePrefix + cnpgQualificationGUID + "$')",
	}, " && ")
	condition := cnpgWriterGuardQualificationCondition(cnpgInfrastructureNamespace, actor)
	qualification := strings.TrimSuffix(strings.TrimPrefix(condition, "!("), ")")
	activeNamespace := strings.Join([]string{
		"namespaceObject != null", "namespaceObject.metadata.name == request.namespace",
		"dyn(namespaceObject.metadata).uid == '" + namespaceUID + "'",
		"!has(namespaceObject.metadata.deletionTimestamp)", "namespaceObject.status.phase == 'Active'",
	}, " && ")
	qualifier := "request.userInfo.username == '" + actor.Username + "' || (has(request.userInfo.uid) && request.userInfo.uid == '" + actor.UID + "')"
	return map[string]any{
		"failurePolicy": "Fail",
		"matchConstraints": map[string]any{"matchPolicy": "Exact", "resourceRules": []map[string]any{{
			"apiGroups": []string{cnpgGroup}, "apiVersions": []string{"*"}, "operations": []string{"*"}, "resources": []string{"*/*"}, "scope": "*",
		}}},
		"matchConditions": []map[string]any{{"name": "qualification-or-enrollment-probe", "expression": "(" + qualifier + ") || (" + probe + ")"}},
		"validations": []map[string]any{
			{"expression": "!(" + probe + ")", "message": "CNPG qualification enrollment probe denied", "reason": "Forbidden",
				"messageExpression": "'" + CNPGQualificationProbeDenial + "' + request.options.fieldManager"},
			{"expression": "(" + probe + ") || (" + qualification + " && " + activeNamespace + ")",
				"message": "CNPG qualification requires the enrolled actor, active namespace and exact dry-run CREATE", "reason": "Forbidden"},
		},
		"auditAnnotations": []map[string]any{{"key": "dry-run-qualified-v1", "valueExpression": "request.userInfo.uid"}},
	}, nil
}

// VerifyCNPGQualificationWebhook checks the independently enforced Iori
// admission path, its cert-manager CA and its exact qualifier exception.
func VerifyCNPGQualificationWebhook(raw []byte, namespace NamespaceTarget, actor WriterIdentity,
	configuration, webhook string, endpoint CNPGWriterGuardWebhookEndpoint,
) (CNPGWriterGuardRevision, error) {
	if !endpoint.valid() || !validCNPGWriterGuardWebhookName(webhook) || !objectName(configuration) {
		return CNPGWriterGuardRevision{}, dborderowner.ErrInvalid
	}
	if _, err := CNPGManagedQualificationPolicySpec(namespace.NamespaceUID, actor); err != nil || namespace.Namespace != cnpgInfrastructureNamespace {
		return CNPGWriterGuardRevision{}, dborderowner.ErrInvalid
	}
	guard := CNPGWriterGuard{cfg: CNPGWriterGuardConfig{Namespace: namespace, Qualifier: actor, VWCName: configuration, WebhookName: webhook, Endpoint: endpoint}}
	return guard.verifyVWC(raw, time.Now())
}

// CNPGQualificationProbeStatus authenticates the native Status cause via the
// pinned API transport. A generic RBAC or webhook refusal cannot activate access.
func CNPGQualificationProbeStatus(raw []byte, guard, manager string) bool {
	return cnpgQualificationPolicyDenial(raw, guard, cnpgGroup, "databases", CNPGQualificationProbeName, CNPGQualificationProbeDenial+manager)
}

// CNPGQualificationAccessProbeStatus recognizes denial by the independent
// RoleBinding transition policy before the single live patch.
func CNPGQualificationAccessProbeStatus(raw []byte, guard string) bool {
	return cnpgQualificationPolicyDenial(raw, CNPGQualificationAccessPolicy, "rbac.authorization.k8s.io", "rolebindings", guard, CNPGQualificationAccessDenial)
}

func cnpgQualificationPolicyDenial(raw []byte, policy, group, resource, name, denial string) bool {
	message := fmt.Sprintf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s", policy, policy, denial)
	status := jsonObject(raw)
	details, _ := status["details"].(map[string]any)
	causes, _ := details["causes"].([]any)
	if status["kind"] != "Status" || status["apiVersion"] != "v1" || status["status"] != "Failure" || status["reason"] != "Forbidden" ||
		status["code"] != json.Number("403") || details["group"] != group || details["kind"] != resource || details["name"] != name || len(causes) != 1 {
		return false
	}
	cause, _ := causes[0].(map[string]any)
	return cause["message"] == message
}

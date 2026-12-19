// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const cnpgVWCVersion = "admissionregistration.k8s.io/v1"

// CNPGWriterGuardWebhookEndpoint pins the protected webhook destination and
// private CA bundle. Configure either the exact URL or the Service triplet.
type CNPGWriterGuardWebhookEndpoint struct {
	URL              string
	ServiceNamespace string
	ServiceName      string
	ServicePort      uint16
	CABundleSHA256   [sha256.Size]byte
}

func (e CNPGWriterGuardWebhookEndpoint) valid() bool {
	if e.CABundleSHA256 == ([sha256.Size]byte{}) {
		return false
	}
	if e.URL == "" {
		return dnsLabel.MatchString(e.ServiceNamespace) && dnsLabel.MatchString(e.ServiceName) && e.ServicePort != 0
	}
	endpoint, err := url.Parse(e.URL)
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Opaque != "" ||
		e.ServiceNamespace != "" || e.ServiceName != "" || e.ServicePort != 0 {
		return false
	}
	origin, err := ioriclient.NormalizeOrigin("https://" + endpoint.Host)
	return err == nil && e.URL == origin+AdmissionPath
}

func (e CNPGWriterGuardWebhookEndpoint) matches(client map[string]any) bool {
	if !fields(client, "url", "service", "caBundle") {
		return false
	}
	encoded, _ := client["caBundle"].(string)
	ca, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || sha256.Sum256(ca) != e.CABundleSHA256 || !x509.NewCertPool().AppendCertsFromPEM(ca) {
		return false
	}
	if e.URL != "" {
		return client["url"] == e.URL && client["service"] == nil
	}
	service, _ := client["service"].(map[string]any)
	port, _ := service["port"].(json.Number)
	if port == "" && service["port"] == nil {
		port = "443"
	}
	number, err := port.Int64()
	return emptyString(client["url"]) && fields(service, "namespace", "name", "path", "port") && err == nil && number == int64(e.ServicePort) &&
		service["namespace"] == e.ServiceNamespace && service["name"] == e.ServiceName && service["path"] == AdmissionPath
}

type CNPGWriterGuardVWCQuery struct {
	APIServer   CNPGWriterGuardAPIServer
	Name        string
	WebhookName string
}

type CNPGWriterGuardVWCRead struct {
	APIServer         CNPGWriterGuardAPIServer
	Object            []byte
	MeasuredAt        time.Time
	UniqueWebhookName bool
}

// ReadCNPGWriterGuardVWC authenticates the selected API-server route, serving
// key and enrolled lifetime. It reads a complete most-recent fleet-wide VWC
// inventory with a separate read identity and measures the read locally.
// UniqueWebhookName means exactly one validating webhook across that inventory
// has the pinned name, and it belongs to Object. Incomplete reads fail closed.
type ReadCNPGWriterGuardVWC func(context.Context, CNPGWriterGuardVWCQuery) (CNPGWriterGuardVWCRead, error)

func validCNPGWriterGuardWebhookName(name string) bool {
	return objectName(name) && strings.Contains(name, ".")
}

// CNPGWriterGuardVWCRevision derives the exact lease coordinates from the
// admissionregistration.k8s.io/v1 VWC read by the installation authority.
func CNPGWriterGuardVWCRevision(raw []byte) (CNPGWriterGuardRevision, error) {
	return cnpgWriterGuardVWCRevision(jsonObject(raw))
}

func cnpgWriterGuardVWCRevision(object map[string]any) (CNPGWriterGuardRevision, error) {
	var revision CNPGWriterGuardRevision
	meta, _ := object["metadata"].(map[string]any)
	revision.Name, _ = meta["name"].(string)
	revision.UID, _ = meta["uid"].(string)
	revision.ResourceVersion, _ = meta["resourceVersion"].(string)
	generation, _ := meta["generation"].(json.Number)
	number, err := generation.Int64()
	hooks, _ := object["webhooks"].([]any)
	if object["apiVersion"] != cnpgVWCVersion || object["kind"] != "ValidatingWebhookConfiguration" || !objectName(revision.Name) ||
		!jwsv1.ValidJTI(revision.UID) || !jwsv1.ValidID(revision.ResourceVersion) || err != nil || number <= 0 || len(hooks) == 0 ||
		!emptyString(meta["namespace"]) || meta["deletionTimestamp"] != nil || meta["deletionGracePeriodSeconds"] != nil {
		return CNPGWriterGuardRevision{}, dborderowner.ErrDenied
	}
	canonical, err := encodeCNPGQualification(hooks, maxReviewSize)
	if err != nil {
		return CNPGWriterGuardRevision{}, err
	}
	revision.Generation = number
	revision.Digest = domainDigest("iori/database/cnpg/writer-admission-vwc/v1", canonical)
	return revision, nil
}

func (g *CNPGWriterGuard) matchesVWC(raw []byte, lease CNPGWriterGuardLease) bool {
	revision, err := g.verifyVWC(raw, lease.Probes[0].StartedAt)
	return err == nil && revision == lease.Revision
}

func (g *CNPGWriterGuard) verifyVWC(raw []byte, activeBy time.Time) (CNPGWriterGuardRevision, error) {
	object := jsonObject(raw)
	revision, err := cnpgWriterGuardVWCRevision(object)
	if err != nil {
		return CNPGWriterGuardRevision{}, err
	}
	meta, _ := object["metadata"].(map[string]any)
	created := auditTime(meta["creationTimestamp"])
	if revision.Name != g.cfg.VWCName || created.IsZero() || created.After(activeBy.Add(cnpgAuditClockSkew)) {
		return CNPGWriterGuardRevision{}, dborderowner.ErrDenied
	}
	hooks, _ := object["webhooks"].([]any)
	var selected map[string]any
	for _, item := range hooks {
		hook, _ := item.(map[string]any)
		if hook["name"] == g.cfg.WebhookName {
			if selected != nil {
				return CNPGWriterGuardRevision{}, dborderowner.ErrDenied
			}
			selected = hook
		}
	}
	if !g.matchesWebhook(selected) {
		return CNPGWriterGuardRevision{}, dborderowner.ErrDenied
	}
	return revision, nil
}

func (g *CNPGWriterGuard) matchesWebhook(hook map[string]any) bool {
	client, _ := hook["clientConfig"].(map[string]any)
	timeout, _ := hook["timeoutSeconds"].(json.Number)
	seconds, err := timeout.Int64()
	return fields(hook, "name", "clientConfig", "failurePolicy", "matchPolicy", "sideEffects", "admissionReviewVersions", "timeoutSeconds",
		"namespaceSelector", "objectSelector", "rules", "matchConditions") && hook["failurePolicy"] == "Fail" && hook["matchPolicy"] == "Exact" &&
		hook["sideEffects"] == "NoneOnDryRun" && exactCNPGWriterGuardString(hook["admissionReviewVersions"], "v1") &&
		(hook["timeoutSeconds"] == nil || err == nil && seconds >= 1 && seconds <= 30) &&
		exactCNPGWriterGuardNamespace(hook["namespaceSelector"], g.cfg.Namespace.Namespace) &&
		emptyCNPGWriterGuardSelector(hook["objectSelector"]) &&
		g.cfg.Endpoint.matches(client) && validCNPGWriterGuardRules(hook["rules"]) && g.matchesConditions(hook["matchConditions"])
}

func exactCNPGWriterGuardNamespace(value any, namespace string) bool {
	selector, _ := value.(map[string]any)
	labels, _ := selector["matchLabels"].(map[string]any)
	return len(selector) == 1 && len(labels) == 1 && labels["kubernetes.io/metadata.name"] == namespace
}

func emptyCNPGWriterGuardSelector(value any) bool {
	selector, ok := value.(map[string]any)
	return value == nil || ok && len(selector) == 0
}

func exactCNPGWriterGuardString(value any, expected string) bool {
	items, ok := value.([]any)
	return ok && len(items) == 1 && items[0] == expected
}

func validCNPGWriterGuardRules(value any) bool {
	rules, ok := value.([]any)
	if !ok || len(rules) == 0 || len(rules) > 3 {
		return false
	}
	covered := make(map[string]bool, 3)
	for _, value := range rules {
		rule, _ := value.(map[string]any)
		resources, _ := rule["resources"].([]any)
		if !fields(rule, "operations", "apiGroups", "apiVersions", "resources", "scope") || rule["scope"] != "Namespaced" ||
			!exactCNPGWriterGuardString(rule["operations"], "CREATE") || !exactCNPGWriterGuardString(rule["apiGroups"], cnpgGroup) ||
			!exactCNPGWriterGuardString(rule["apiVersions"], cnpgVersion) || len(resources) == 0 || len(resources) > 3 {
			return false
		}
		for _, candidate := range resources {
			resource, _ := candidate.(string)
			if resource != "clusters" && resource != "databases" && resource != "databaseroles" || covered[resource] {
				return false
			}
			covered[resource] = true
		}
	}
	return len(covered) == 3
}

func (g *CNPGWriterGuard) matchesConditions(raw any) bool {
	conditions, ok := raw.([]any)
	if g.cfg.Qualifier == (WriterIdentity{}) {
		return raw == nil || ok && len(conditions) == 0
	}
	if !ok || len(conditions) != 1 {
		return false
	}
	condition, _ := conditions[0].(map[string]any)
	qualifier := g.cfg.Qualifier
	guard, _, _ := strings.Cut(cnpgQualificationGuardMarker(g.cfg.Namespace.NamespaceUID, qualifier.UID), "/")
	return len(condition) == 2 && condition["name"] == strings.TrimPrefix(guard, "iori-cnpg-") &&
		condition["expression"] == cnpgWriterGuardQualificationCondition(g.cfg.Namespace.Namespace, qualifier)
}

// Keep this exact qualifier-only exception aligned with the installation
// renderer. Any additional condition could exempt the original native writer.
func cnpgWriterGuardQualificationCondition(namespace string, qualifier WriterIdentity) string {
	const order = "iori-[0-9a-f]{24}-pg"
	const nonce = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
	return "!(" + strings.Join([]string{
		"request.operation == 'CREATE'", "has(request.dryRun)", "request.dryRun == true",
		"request.userInfo.username == '" + qualifier.Username + "'", "has(request.userInfo.uid)", "request.userInfo.uid == '" + qualifier.UID + "'",
		"request.namespace == '" + namespace + "'", "request.resource.group == '" + cnpgGroup + "'", "request.resource.version == 'v1'",
		"request.kind.group == '" + cnpgGroup + "'", "request.kind.version == 'v1'",
		"(!has(request.subResource) || request.subResource == '')", "(!has(request.requestSubResource) || request.requestSubResource == '')",
		"request.requestResource == request.resource", "request.requestKind == request.kind",
		"((request.resource.resource == 'clusters' && request.kind.kind == 'Cluster' && request.name.matches('^" + order + "$')) || " +
			"(request.resource.resource == 'databases' && request.kind.kind == 'Database' && request.name.matches('^" + order + "-application$')) || " +
			"(request.resource.resource == 'databaseroles' && request.kind.kind == 'DatabaseRole' && request.name.matches('^" + order + "-(migration|runtime)$')))",
		"object != null", "object.metadata.name == request.name", "object.metadata.namespace == request.namespace",
		"has(request.options)", "has(request.options.dryRun)", "request.options.dryRun == ['All']",
		"has(request.options.fieldValidation)", "request.options.fieldValidation == 'Strict'", "has(request.options.fieldManager)",
		"request.options.fieldManager.matches('^iori-db-qualify-v1-" + nonce + "$')",
	}, " && ") + ")"
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// ManagedHTTPSProjectedWriter returns the actor bound to a projected token.
// kube-apiserver independently authenticates the credential on the native POST.
func ManagedHTTPSProjectedWriter(credential string) (PreparedWorkloadCreateActor, error) {
	if len(credential) > maxCredentialSize {
		return PreparedWorkloadCreateActor{}, ErrInvalidConfig
	}
	return preparedWorkloadCreateActor(credential)
}

// Valid checks the frozen CREATE envelope. Live authority and the admitted
// object's full shape are checked separately.
func (a ManagedHTTPSCreateAttempt) Valid() bool {
	if !jwsv1.ValidID(a.InstallationID) || !jwsv1.ValidID(a.ClusterID) || a.Namespace != a.AccountID ||
		!nameform.OK(a.AccountID) || !jwsv1.ValidID(a.ProjectID) || !jwsv1.ValidApplicationID(a.ApplicationID) ||
		!jwsv1.ValidEnvironmentID(a.EnvironmentID) || !nameform.OK(a.ComponentID) || !nameform.OK(a.Name) ||
		!routeReferenceUID(a.NamespaceUID) || !routeReferenceUID(a.DeploymentUID) || a.NamespaceUID == a.DeploymentUID ||
		!jwsv1.ValidJTI(a.AuditID) || !validWorkloadMarker(a.BodySHA256, "sha256:") || !a.Revision.valid() ||
		a.DispatchBefore.IsZero() || a.DispatchBefore.Location() != time.UTC || a.DispatchBefore.Year() > 9999 {
		return false
	}
	switch a.Kind {
	case "NetworkPolicy":
		return a.APIVersion == "networking.k8s.io/v1" && a.Resource == "networkpolicies"
	case "Service":
		return a.APIVersion == "v1" && a.Resource == "services"
	case "Certificate":
		return a.APIVersion == managedHTTPSCertVersion && a.Resource == "certificates"
	case "EnvoyProxy":
		return a.APIVersion == managedHTTPSEnvoyGroup+"/v1alpha1" && a.Resource == "envoyproxies"
	case "Gateway":
		return a.APIVersion == routeGatewayVersion && a.Resource == "gateways"
	case "HTTPRoute":
		return a.APIVersion == routeGatewayVersion && a.Resource == "httproutes"
	default:
		return false
	}
}

// CreateFieldManager carries the request's identity into the AdmissionReview
// options. It correlates a POST with its private arming and is public metadata.
func (a ManagedHTTPSCreateAttempt) CreateFieldManager() string {
	if a.Auditless {
		return "iori-managed-https-" + a.AuditID
	}
	return ""
}

// CheckCreateAdmission compares the frozen writer request with a freshly
// resolved route, then fingerprints the final validating admission object.
// The returned UID belongs to the candidate supplied by kube-apiserver.
func (p *ManagedHTTPSRoute) CheckCreateAdmission(a ManagedHTTPSCreateAttempt, raw []byte) (UID, error) {
	if p == nil || !a.Valid() {
		return "", ErrInvalidConfig
	}
	for _, item := range p.objects {
		if item.resource.kind != a.Kind {
			continue
		}
		spec, err := json.Marshal(item.spec)
		if err != nil {
			return "", ErrInvalidConfig
		}
		frozen, _, err := (managedHTTPSWrite{plan: p}).createRequest(item.resource, managedHTTPSClaim{
			AuditID: a.AuditID, CreateBefore: a.DispatchBefore, CreateVersion: a.Revision, Pending: spec, Auditless: a.Auditless,
		})
		if err != nil || frozen != a {
			return "", ErrManagedHTTPSMismatch
		}
		return a.matchCreateObject(raw, true)
	}
	return "", ErrManagedHTTPSMismatch
}

// MatchesCreateAuditRequest checks the decoded native POST body recorded by
// kube-apiserver before it assigns CREATE metadata and allocates Service IPs.
func (a ManagedHTTPSCreateAttempt) MatchesCreateAuditRequest(raw []byte) bool {
	if !a.Valid() {
		return false
	}
	_, err := a.matchCreateObject(raw, false)
	return err == nil
}

func (a ManagedHTTPSCreateAttempt) matchCreateObject(raw []byte, final bool) (UID, error) {
	object, err := nativecreate.DecodeObject(raw)
	metadata, _ := object["metadata"].(map[string]any)
	spec, _ := object["spec"].(map[string]any)
	if err != nil || metadata == nil || spec == nil || object["apiVersion"] != a.APIVersion || object["kind"] != a.Kind ||
		metadata["name"] != a.Name || metadata["namespace"] != a.Namespace {
		return "", ErrManagedHTTPSMismatch
	}
	var uid string
	if final {
		uid, _ = metadata["uid"].(string)
		if !jwsv1.ValidJTI(uid) || uid == a.NamespaceUID || uid == a.DeploymentUID ||
			!managedHTTPSAdmissionTimestamp(metadata["creationTimestamp"]) || !managedHTTPSAdmissionFields(a, metadata["managedFields"]) ||
			(metadata["generation"] != nil && metadata["generation"] != json.Number("1")) {
			return "", ErrManagedHTTPSMismatch
		}
		for _, field := range []string{"uid", "creationTimestamp", "generation", "managedFields"} {
			delete(metadata, field)
		}
	} else if metadata["creationTimestamp"] == nil {
		delete(metadata, "creationTimestamp")
	}
	if status, exists := object["status"]; exists && managedHTTPSCreateEmptyStatus(a.Kind, status) {
		delete(object, "status")
	}
	if !normalizeManagedHTTPSCreateSpec(a.Kind, spec, final) {
		return "", ErrManagedHTTPSMismatch
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		return "", ErrManagedHTTPSMismatch
	}
	canonical, err := canonicalManagedHTTPSJSON(encoded)
	if err != nil || managedHTTPSSHA256(canonical) != a.BodySHA256 {
		return "", ErrManagedHTTPSMismatch
	}
	return UID(uid), nil
}

func managedHTTPSCreateEmptyStatus(kind string, status any) bool {
	if reflect.DeepEqual(status, map[string]any{}) {
		return true
	}
	switch kind {
	case "Service":
		return reflect.DeepEqual(status, map[string]any{"loadBalancer": map[string]any{}})
	case "Gateway":
		// Gateway API defaults the decoded request's status before REST
		// resets the status subresource. These conditions assert no readiness.
		condition := func(kind string) map[string]any {
			return map[string]any{"lastTransitionTime": "1970-01-01T00:00:00Z", "message": "Waiting for controller",
				"reason": "Pending", "status": "Unknown", "type": kind}
		}
		return reflect.DeepEqual(status, map[string]any{"conditions": []any{condition("Accepted"), condition("Programmed")}})
	default:
		return false
	}
}

func managedHTTPSAdmissionTimestamp(raw any) bool {
	text, _ := raw.(string)
	stamp, err := time.Parse(time.RFC3339, text)
	return err == nil && !stamp.IsZero() && stamp.UTC().Format(time.RFC3339) == text
}

func managedHTTPSAdmissionFields(a ManagedHTTPSCreateAttempt, raw any) bool {
	entries, ok := raw.([]any)
	if !ok || len(entries) != 1 {
		return false
	}
	entry, _ := entries[0].(map[string]any)
	return managedHTTPSCreateManagerEntry(a, entry)
}

func (a ManagedHTTPSCreateAttempt) matchesStoredCreateManager(raw json.RawMessage) bool {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return false
	}
	var found bool
	for _, raw := range entries {
		entry, err := nativecreate.DecodeObject(raw)
		if err != nil {
			return false
		}
		if entry["subresource"] == "status" {
			// Kubernetes controllers can own status before the writer reads
			// back a CREATE. Their entries must cover only status.
			fields, _ := entry["fieldsV1"].(map[string]any)
			if _, ok := fields["f:status"].(map[string]any); !ok || len(fields) != 1 {
				return false
			}
			continue
		}
		if found || !managedHTTPSCreateManagerEntry(a, entry) {
			return false
		}
		found = true
	}
	return found
}

func managedHTTPSCreateManagerEntry(a ManagedHTTPSCreateAttempt, entry map[string]any) bool {
	fields, _ := entry["fieldsV1"].(map[string]any)
	// Kubernetes records the explicit CreateOptions manager, or derives it
	// from the writer's Go User-Agent, before Service REST allocates an IP.
	manager := a.CreateFieldManager()
	if manager == "" {
		manager = "Go-http-client"
	}
	meta, _ := fields["f:metadata"].(map[string]any)
	if len(entry) != 6 || entry["apiVersion"] != a.APIVersion || entry["manager"] != manager ||
		entry["operation"] != "Update" || entry["fieldsType"] != "FieldsV1" ||
		!managedHTTPSAdmissionTimestamp(entry["time"]) || len(fields) != 2 || len(meta) == 0 {
		return false
	}
	spec, _ := fields["f:spec"].(map[string]any)
	if len(spec) == 0 {
		return false
	}
	if a.Auditless {
		annotations, _ := meta["f:annotations"].(map[string]any)
		owners, _ := meta["f:ownerReferences"].(map[string]any)
		if len(annotations) == 0 || len(owners) == 0 {
			return false
		}
	}
	if a.Kind == "Service" {
		for _, field := range []string{"clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"} {
			if _, authored := spec["f:"+field]; authored {
				return false
			}
		}
	}
	return true
}

func normalizeManagedHTTPSCreateSpec(kind string, spec map[string]any, final bool) bool {
	switch kind {
	case "Service":
		if final && !removeManagedHTTPSCreateServiceAllocation(spec) {
			return false
		}
		if spec["internalTrafficPolicy"] == "Cluster" {
			delete(spec, "internalTrafficPolicy")
		}
		if spec["sessionAffinity"] == "None" {
			delete(spec, "sessionAffinity")
		}
	case "Certificate":
		if spec["isCA"] == false {
			delete(spec, "isCA")
		}
		if spec["encodeUsagesInRequest"] == true {
			delete(spec, "encodeUsagesInRequest")
		}
	case "EnvoyProxy":
		if reflect.DeepEqual(spec["logging"], map[string]any{"level": map[string]any{"default": "warn"}}) {
			delete(spec, "logging")
		}
		provider, _ := spec["provider"].(map[string]any)
		kube, _ := provider["kubernetes"].(map[string]any)
		service, _ := kube["envoyService"].(map[string]any)
		if service["externalTrafficPolicy"] == "Local" {
			delete(service, "externalTrafficPolicy")
		}
	case "HTTPRoute":
		rules, _ := spec["rules"].([]any)
		if len(rules) != 1 {
			return false
		}
		rule, _ := rules[0].(map[string]any)
		if reflect.DeepEqual(rule["matches"], []any{map[string]any{"path": map[string]any{"type": "PathPrefix", "value": "/"}}}) {
			delete(rule, "matches")
		}
		backends, _ := rule["backendRefs"].([]any)
		if len(backends) != 1 {
			return false
		}
		backend, _ := backends[0].(map[string]any)
		if backend["weight"] == json.Number("1") {
			delete(backend, "weight")
		}
	}
	return true
}

func removeManagedHTTPSCreateServiceAllocation(spec map[string]any) bool {
	text, _ := spec["clusterIP"].(string)
	address, err := netip.ParseAddr(text)
	if err != nil || !address.IsGlobalUnicast() || address.Is4In6() || address.String() != text {
		return false
	}
	family := "IPv6"
	if address.Is4() {
		family = "IPv4"
	}
	if spec["ipFamilyPolicy"] != "SingleStack" || !reflect.DeepEqual(spec["clusterIPs"], []any{text}) ||
		!reflect.DeepEqual(spec["ipFamilies"], []any{family}) {
		return false
	}
	for _, field := range []string{"clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"} {
		delete(spec, field)
	}
	return true
}

// VerifyCreateWorkload brackets the workload and namespace reads with exact
// resourceVersions. The installed owner must also prevent namespace name
// reuse while an authorized CREATE can still reach Kubernetes storage.
func (o *ManagedHTTPSObserver) VerifyCreateWorkload(ctx context.Context, plan *ManagedHTTPSRoute) error {
	if o == nil || o.api == nil || plan == nil || len(plan.objects) == 0 || ctx == nil {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	credential, err := readCredential(ctx, o.credentials)
	if err != nil {
		return err
	}
	before, err := o.readWorkload(ctx, credential, plan)
	if err != nil {
		return err
	}
	after, err := o.readWorkload(ctx, credential, plan)
	if err != nil {
		return err
	}
	for resource, stamp := range before {
		if stamp != after[resource] {
			return ErrManagedHTTPSMismatch
		}
	}
	namespace := routeReferenceResource{"", "v1", "Namespace", "namespaces", "", plan.target.Address.AccountID}
	current, err := o.read(ctx, credential, managedHTTPSIdentity{namespace, plan.target.Deployment.NamespaceUID})
	if err != nil {
		return err
	}
	if current.stamp != before[namespace] {
		return ErrManagedHTTPSMismatch
	}
	return ctx.Err()
}

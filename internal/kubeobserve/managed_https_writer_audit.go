// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

func (s managedHTTPSWrite) auditUID(ctx context.Context, ref routeReferenceResource, attempt ManagedHTTPSCreateAttempt,
	body, desired json.RawMessage,
) string {
	audit := s.writer.config.Audit
	raw, err := audit.Read(ctx, attempt.AuditID, audit.Writer, audit.WriterUID)
	if err != nil || ctx.Err() != nil || len(raw) > MaxMetadataAuditEventBytes || !utf8.Valid(raw) {
		return ""
	}
	var (
		kind, version, level, stage, verb, uri, id                string
		received, completed                                       time.Time
		actor, reference, status, request, response, impersonated json.RawMessage
	)
	if readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "stage": &stage, "verb": &verb,
		"auditID": &id, "requestURI": &uri, "requestReceivedTimestamp": &received, "stageTimestamp": &completed,
		"user": &actor, "objectRef": &reference, "responseStatus": &status, "impersonatedUser": &impersonated,
		"requestObject": &request, "responseObject": &response,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "RequestResponse" || stage != "ResponseComplete" ||
		verb != "create" || id != attempt.AuditID || uri != managedHTTPSCollection(ref) ||
		received.IsZero() || !received.Before(attempt.DispatchBefore) || completed.Before(received) || len(impersonated) != 0 {
		return ""
	}
	var username, userUID, group, nativeResource, nativeVersion, subresource, namespace, name, referenceUID string
	var code int
	if readObject(actor, map[string]any{"username": &username, "uid": &userUID}) != nil || username != audit.Writer || userUID != audit.WriterUID ||
		readObject(status, map[string]any{"code": &code}) != nil || code != http.StatusCreated ||
		readObject(reference, map[string]any{
			"resource": &nativeResource, "apiGroup": &group, "apiVersion": &nativeVersion, "subresource": &subresource,
			"namespace": &namespace, "name": &name, "uid": &referenceUID,
		}) != nil || nativeResource != ref.plural || nativeVersion != strings.TrimPrefix(ref.version, ref.group+"/") ||
		group != ref.group || subresource != "" || namespace != ref.namespace || name != ref.name ||
		!s.matchesAuditRequest(ref, request, body, desired) {
		return ""
	}
	doc, err := decodeManagedHTTPSResource(response, managedHTTPSIdentity{resource: ref})
	if err != nil || !s.owns(ref.kind, doc) || (referenceUID != "" && referenceUID != doc.stamp.uid) ||
		!managedHTTPSWriterSpecEqual(ref.kind, doc.spec, desired) {
		return ""
	}
	return doc.stamp.uid
}

func (s managedHTTPSWrite) matchesAuditRequest(ref routeReferenceResource, raw, body, desired json.RawMessage) bool {
	norm, err := canonicalManagedHTTPSJSON(raw)
	if err == nil && bytes.Equal(norm, body) {
		return true
	}
	// A RequestResponse audit policy can record the decoded, defaulted request.
	var kind, version, name, namespace string
	var metadata, spec json.RawMessage
	var annotations podLabels
	var owners []managedHTTPSOwnerReference
	return readObject(raw, map[string]any{"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec}) == nil &&
		kind == ref.kind && version == ref.version &&
		readObject(metadata, map[string]any{"name": &name, "namespace": &namespace, "annotations": &annotations, "ownerReferences": &owners}) == nil &&
		name == ref.name && namespace == ref.namespace && s.owns(ref.kind, managedHTTPSDocument{
		routeReferenceDocument: routeReferenceDocument{annotations: annotations}, owners: owners,
	}) && managedHTTPSWriterSpecEqual(ref.kind, spec, desired)
}

func managedHTTPSWriterSpecEqual(kind string, live, desired json.RawMessage) bool {
	var expected map[string]any
	if json.Unmarshal(desired, &expected) != nil || expected == nil {
		return false
	}
	switch kind {
	case "NetworkPolicy", "EnvoyProxy", "Certificate", "Gateway":
		return managedHTTPSExactSpec(kind, live, expected)
	}

	var state map[string]any
	if json.Unmarshal(live, &state) != nil || state == nil {
		return false
	}
	switch kind {
	case "Service":
		for _, field := range []string{"clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"} {
			delete(state, field)
		}
		if state["sessionAffinity"] == "None" {
			delete(state, "sessionAffinity")
		}
		if state["internalTrafficPolicy"] == "Cluster" {
			delete(state, "internalTrafficPolicy")
		}
	case "HTTPRoute":
		rules, _ := state["rules"].([]any)
		if len(rules) == 1 {
			rule, _ := rules[0].(map[string]any)
			if reflect.DeepEqual(rule["matches"], []any{map[string]any{"path": map[string]any{"type": "PathPrefix", "value": "/"}}}) {
				delete(rule, "matches")
			}
			backends, _ := rule["backendRefs"].([]any)
			if len(backends) == 1 {
				backend, _ := backends[0].(map[string]any)
				if backend["weight"] == float64(1) {
					delete(backend, "weight")
				}
			}
		}
	default:
		return false
	}
	return reflect.DeepEqual(state, expected)
}

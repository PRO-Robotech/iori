// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

// WorkloadIdentityCreateAudit pins the lost-reply recovery authority. Read
// must use a protected audit sink for the same cluster and return a unique
// terminal event for the Audit-ID and authenticated writer. The audit policy
// needs RequestResponse for the writer's native Namespace and ServiceAccount
// CREATE requests. A zero config leaves unconfirmed attempts closed.
type WorkloadIdentityCreateAudit struct {
	Writer    string
	WriterUID string
	Read      func(ctx context.Context, auditID, writer, writerUID string) ([]byte, error)
}

func (a WorkloadIdentityCreateAudit) valid() bool {
	if a.Read == nil {
		return a.Writer == "" && a.WriterUID == ""
	}
	actor, ok := strings.CutPrefix(a.Writer, "system:serviceaccount:")
	namespace, name, separated := strings.Cut(actor, ":")
	return ok && separated && nameform.OK(namespace) && dnsSubdomain(name) && visibleASCII(a.WriterUID, 512)
}

func (a WorkloadIdentityCreateAudit) recover(ctx context.Context, resource workloadIdentityResource, attempt WorkloadIdentityRecord) UID {
	if a.Read == nil {
		return ""
	}
	raw, err := a.Read(ctx, attempt.AuditID, a.Writer, a.WriterUID)
	if err != nil || ctx.Err() != nil {
		return ""
	}
	var kind, version, level, stage, verb, uri, id string
	var received, completed time.Time
	var actor, reference, status, request, response, impersonated json.RawMessage
	if len(raw) > MaxMetadataAuditEventBytes || !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "stage": &stage, "verb": &verb,
		"auditID": &id, "requestURI": &uri, "requestReceivedTimestamp": &received, "stageTimestamp": &completed,
		"user": &actor, "objectRef": &reference, "responseStatus": &status, "impersonatedUser": &impersonated,
		"requestObject": &request, "responseObject": &response,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "RequestResponse" || stage != "ResponseComplete" ||
		verb != "create" || id != attempt.AuditID || uri != resource.collection || received.IsZero() ||
		completed.Before(received) || len(impersonated) != 0 {
		return ""
	}

	var username, userUID, group, subresource, nativeResource, nativeVersion, namespace, name string
	var responseStatus, reason, message string
	var details json.RawMessage
	var referenceUID UID
	var code int
	if readObject(actor, map[string]any{"username": &username, "uid": &userUID}) != nil ||
		username != a.Writer || userUID != a.WriterUID ||
		readObject(status, map[string]any{
			"code": &code, "status": &responseStatus, "reason": &reason, "message": &message, "details": &details,
		}) != nil || code != http.StatusCreated || responseStatus != "" || reason != "" || message != "" || len(details) != 0 ||
		readObject(reference, map[string]any{
			"resource": &nativeResource, "apiGroup": &group, "apiVersion": &nativeVersion, "subresource": &subresource,
			"namespace": &namespace, "name": &name, "uid": &referenceUID,
		}) != nil || nativeResource != resource.resource || nativeVersion != "v1" || group != "" || subresource != "" ||
		namespace != resource.namespace || name != resource.name || !resource.provenance(request, attempt.Marker) {
		return ""
	}
	uid, err := resource.liveUID(response, attempt.Marker)
	if err != nil || (referenceUID != "" && referenceUID != uid) {
		return ""
	}
	return uid
}

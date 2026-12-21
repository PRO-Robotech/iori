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
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// WorkloadSlotCreateAuditAnnotation is emitted by the installed fail-closed
// validating webhook when it admits a live CREATE of the exact dormant slot.
// The webhook obtains the candidate UID from the final native Deployment.
const WorkloadSlotCreateAuditAnnotation = "workload-slot-create-v1"

// WorkloadSlotCreateAuditRecord is the webhook's JSON annotation value.
type WorkloadSlotCreateAuditRecord struct {
	Namespace         string `json:"namespace"`
	NamespaceUID      UID    `json:"namespaceUid"`
	Name              string `json:"name"`
	ServiceAccount    string `json:"serviceAccount"`
	ServiceAccountUID UID    `json:"serviceAccountUid"`
	IntentMarker      string `json:"intentMarker"`
	CandidateUID      UID    `json:"candidateUid"`
}

// WorkloadSlotCreateAudit pins the native audit authority for optional lost
// reply recovery. Read must return the unique terminal event from the same
// cluster for the given Audit-ID and authenticated user. A protected
// JobFenceCreateAuditFile reader can select this event when its sink includes
// Deployment CREATE.
type WorkloadSlotCreateAudit struct {
	Writer, WriterUID, Webhook string
	Read                       func(ctx context.Context, auditID, writer, writerUID string) ([]byte, error)
}

// RecoverCreated joins positive audit evidence for the established dispatch to
// a fresh exact-UID Kubernetes read. Call it only for an attempted durable
// intent whose UID was lost with the CREATE outcome.
func (r *WorkloadSlotCreator) RecoverCreated(ctx context.Context, intent WorkloadSlotCreateIntent,
	source WorkloadSlotCreateAudit,
) (workloadfence.ObjectState, error) {
	marker, err := r.intentMarker(intent)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	if source.Read == nil || !validWorkloadSlotAudit(source, intent.AuditID) {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	ctx, cancel := context.WithTimeout(ctx, r.scope.timeout)
	defer cancel()
	raw, err := source.Read(ctx, intent.AuditID, source.Writer, source.WriterUID)
	if err != nil || ctx.Err() != nil {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	uid := r.candidateUID(raw, intent.AuditID, marker, source)
	if uid == "" {
		return workloadfence.ObjectState{}, ErrWorkloadSlotUnconfirmed
	}
	return r.readCreated(ctx, marker, uid)
}

func validWorkloadSlotAudit(cfg WorkloadSlotCreateAudit, auditID string) bool {
	actor, ok := strings.CutPrefix(cfg.Writer, "system:serviceaccount:")
	namespace, name, separated := strings.Cut(actor, ":")
	return ok && separated && nameform.OK(namespace) && dnsSubdomain(name) &&
		validJobFenceAuditPrincipal(auditID, cfg.Writer, cfg.WriterUID) && dnsSubdomain(cfg.Webhook) && strings.Contains(cfg.Webhook, ".")
}

func (r *WorkloadSlotCreator) candidateUID(raw []byte, auditID, marker string, source WorkloadSlotCreateAudit) UID {
	var kind, version, level, stage, verb, uri, id string
	var received, completed time.Time
	var actor, reference, status, annotations, requestBody, responseBody, impersonated json.RawMessage
	if len(raw) > MaxMetadataAuditEventBytes || !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "stage": &stage, "verb": &verb,
		"auditID": &id, "requestURI": &uri, "requestReceivedTimestamp": &received, "stageTimestamp": &completed,
		"user": &actor, "objectRef": &reference, "responseStatus": &status, "annotations": &annotations,
		"requestObject": &requestBody, "responseObject": &responseBody, "impersonatedUser": &impersonated,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "Metadata" || stage != "ResponseComplete" ||
		verb != "create" || id != auditID || uri != r.path || received.IsZero() || completed.Before(received) ||
		len(requestBody) != 0 || len(responseBody) != 0 || len(impersonated) != 0 {
		return ""
	}
	var writer, writerUID, responseStatus, reason, message string
	var details json.RawMessage
	var code int
	var annotation string
	if readObject(actor, map[string]any{"username": &writer, "uid": &writerUID}) != nil ||
		writer != source.Writer || writerUID != source.WriterUID ||
		readObject(status, map[string]any{"code": &code, "status": &responseStatus, "reason": &reason, "message": &message,
			"details": &details}) != nil || code != http.StatusCreated || responseStatus != "" ||
		reason != "" || message != "" || len(details) != 0 ||
		readObject(annotations, map[string]any{source.Webhook + "/" + WorkloadSlotCreateAuditAnnotation: &annotation}) != nil {
		return ""
	}
	var record WorkloadSlotCreateAuditRecord
	if len(annotation) > 16<<10 || !utf8.ValidString(annotation) || readObject([]byte(annotation), map[string]any{
		"namespace": &record.Namespace, "namespaceUid": &record.NamespaceUID, "name": &record.Name,
		"serviceAccount": &record.ServiceAccount, "serviceAccountUid": &record.ServiceAccountUID,
		"intentMarker": &record.IntentMarker, "candidateUid": &record.CandidateUID,
	}) != nil || record.Namespace != r.object.Namespace || record.NamespaceUID != r.scope.namespaceUID ||
		record.Name != r.object.Name || record.ServiceAccount != r.slot.ServiceAccount ||
		record.ServiceAccountUID != UID(r.slot.ServiceAccountUID) || record.IntentMarker != marker ||
		!jwsv1.ValidID(string(record.CandidateUID)) {
		return ""
	}
	var resource, group, apiVersion, subresource, namespace, name string
	var referenceUID UID
	if readObject(reference, map[string]any{
		"resource": &resource, "apiGroup": &group, "apiVersion": &apiVersion, "subresource": &subresource,
		"namespace": &namespace, "name": &name, "uid": &referenceUID,
	}) != nil || resource != "deployments" || group != "apps" || apiVersion != "v1" || subresource != "" ||
		namespace != record.Namespace || (name != "" && name != record.Name) || (referenceUID != "" && referenceUID != record.CandidateUID) {
		return ""
	}
	return record.CandidateUID
}

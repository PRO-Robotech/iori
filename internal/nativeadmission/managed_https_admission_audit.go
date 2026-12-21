// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

type managedHTTPSAuditEvent struct {
	Kind, APIVersion, Level, Stage, Verb, AuditID, RequestURI string
	RequestReceivedTimestamp, StageTimestamp                  time.Time
	User                                                      nativeAdmissionUser
	ImpersonatedUser                                          json.RawMessage
	ObjectRef                                                 struct {
		APIVersion, APIGroup, Resource, Subresource, Name, Namespace, UID string
	}
	ResponseStatus                managedHTTPSAuditStatus
	RequestObject, ResponseObject json.RawMessage
	Annotations                   map[string]string
}

type managedHTTPSAuditStatus struct {
	APIVersion, Kind, Status, Reason string
	Code                             int
}

func managedHTTPSAuditWitness(auditID, reviewUID, candidateUID string) string {
	return auditID + "/" + reviewUID + "/" + candidateUID
}

// Audit supplies the writer's lost-response callback. It returns the native
// event only if the kube-apiserver reports HTTP 201 with the candidate UID
// that this validating webhook durably admitted for the same dispatch.
func (h *ManagedHTTPSAdmission) Audit() kubeobserve.WorkloadIdentityCreateAudit {
	if h.config.ReadAudit == nil {
		return kubeobserve.WorkloadIdentityCreateAudit{}
	}
	return kubeobserve.WorkloadIdentityCreateAudit{Writer: h.config.Writer.Username, WriterUID: h.config.Writer.UID, Read: h.readCreateAudit}
}

func (h *ManagedHTTPSAdmission) readCreateAudit(ctx context.Context, auditID, writer, writerUID string) ([]byte, error) {
	if h.config.ReadAudit == nil || ctx == nil || ctx.Err() != nil || writer != h.config.Writer.Username || writerUID != h.config.Writer.UID {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	armed, err := h.loadArming(ctx, auditID)
	if err != nil || armed.ClosedBeforeArming {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	decision, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](h, h.decisionName(auditID))
	if err != nil || !decision.allowed(armed) {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	raw, event, err := h.readManagedHTTPSAudit(ctx, armed)
	prefix := ManagedHTTPSCreateWebhookName + "/"
	if err != nil || event.ResponseStatus.Code != http.StatusCreated ||
		event.Annotations[prefix+managedHTTPSWitnessAnnotation] != managedHTTPSAuditWitness(auditID, decision.ReviewUID, decision.CandidateUID) ||
		event.Annotations[prefix+managedHTTPSRefusalAnnotation] != "" ||
		!event.createdCandidate(armed.Attempt, decision.CandidateUID) || ctx.Err() != nil {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	return bytes.Clone(raw), nil
}

func (h *ManagedHTTPSAdmission) readManagedHTTPSAudit(ctx context.Context, armed managedHTTPSCreateArming) ([]byte, managedHTTPSAuditEvent, error) {
	var event managedHTTPSAuditEvent
	a, actor := armed.Attempt, armed.Actor
	raw, err := h.config.ReadAudit(ctx, a.AuditID, actor.Username, actor.UID)
	if err != nil || ctx.Err() != nil || len(raw) > kubeobserve.MaxMetadataAuditEventBytes {
		return nil, event, kubeobserve.ErrManagedHTTPSPending
	}
	if _, err := nativecreate.DecodeObject(raw); err != nil || json.Unmarshal(raw, &event) != nil || !event.matches(armed) {
		return nil, event, kubeobserve.ErrManagedHTTPSPending
	}
	return raw, event, nil
}

func (e managedHTTPSAuditEvent) matches(armed managedHTTPSCreateArming) bool {
	a := armed.Attempt
	group, version, grouped := strings.Cut(a.APIVersion, "/")
	collection := "/apis/" + a.APIVersion
	if !grouped {
		group, version, collection = "", a.APIVersion, "/api/"+a.APIVersion
	}
	ref := e.ObjectRef
	return e.Kind == "Event" && e.APIVersion == "audit.k8s.io/v1" && e.Level == "RequestResponse" && e.Stage == "ResponseComplete" &&
		e.Verb == "create" && e.AuditID == a.AuditID && len(e.ImpersonatedUser) == 0 && e.User.matches(armed.Actor) &&
		e.RequestURI == collection+"/namespaces/"+a.Namespace+"/"+a.Resource && !e.RequestReceivedTimestamp.IsZero() &&
		e.RequestReceivedTimestamp.Before(a.DispatchBefore) && !e.StageTimestamp.Before(e.RequestReceivedTimestamp) &&
		ref.APIGroup == group && ref.APIVersion == version && ref.Resource == a.Resource && ref.Subresource == "" &&
		ref.Namespace == a.Namespace && ref.Name == a.Name && a.MatchesCreateAuditRequest(e.RequestObject)
}

func (e managedHTTPSAuditEvent) createdCandidate(a kubeobserve.ManagedHTTPSCreateAttempt, uid string) bool {
	var obj struct {
		APIVersion, Kind string
		Metadata         struct{ Name, Namespace, UID string }
	}
	return json.Unmarshal(e.ResponseObject, &obj) == nil && obj.APIVersion == a.APIVersion && obj.Kind == a.Kind &&
		obj.Metadata.Name == a.Name && obj.Metadata.Namespace == a.Namespace && obj.Metadata.UID == uid &&
		(e.ObjectRef.UID == "" || e.ObjectRef.UID == uid)
}

func (e managedHTTPSAuditEvent) definitivelyRejected(auditID string) bool {
	// Forbidden is a pre-write rejection. ServiceUnavailable is conclusive
	// only when the webhook's own denial reached kube-apiserver and was
	// attached to the terminal event for this exact native request.
	prefix := ManagedHTTPSCreateWebhookName + "/"
	reason, code := e.ResponseStatus.Reason, e.ResponseStatus.Code
	if e.ObjectRef.UID != "" || e.Annotations[prefix+managedHTTPSWitnessAnnotation] != "" ||
		!(code == http.StatusForbidden && reason == "Forbidden" || code == http.StatusServiceUnavailable &&
			reason == "ServiceUnavailable" && e.Annotations[prefix+managedHTTPSRefusalAnnotation] == auditID) {
		return false
	}
	var body managedHTTPSAuditStatus
	return json.Unmarshal(e.ResponseObject, &body) == nil && body.APIVersion == "v1" && body.Kind == "Status" &&
		body.Status == "Failure" && body.Reason == reason && body.Code == code
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// JobFenceCreateAuditAnnotation is the annotation key in AdmissionResponse.
// Kubernetes records it under the validating webhook's name. The issuer must
// emit it only on allowing a live, explicit-name batch/v1 Job CREATE after
// verifying the entire protected sentinel shape and its exact claimed permit.
// The JSON value contains namespace, namespaceUID, name, fenceMarker,
// candidateUID, sentinelImage and matchLabels. candidateUID is the
// apiserver-assigned UID from the final Job presented at admission.
const JobFenceCreateAuditAnnotation = "job-fence-create-v1"

// JobFenceCreateDenialAuditAnnotation attests an exact fence denied after the
// protected run owns the slot. It adds retainedRunUID to the CREATE payload.
const JobFenceCreateDenialAuditAnnotation = "job-fence-create-retained-run-denial-v1"

// JobFenceCreateRetainedRunDenialMessage is the guard's Forbidden message.
// Kubernetes prefixes it with the name of the rejecting validating webhook.
const JobFenceCreateRetainedRunDenialMessage = "the Job fence was denied because its run is retained"

var ErrInvalidJobFenceCreateAudit = fmt.Errorf("%w: invalid Kubernetes Job fence CREATE audit evidence", ErrUnavailable)

// JobFenceCreateAuditQuery carries trusted installation inputs. AuditID comes
// from the already issued, single dispatch. Retained is the expected physical
// identity from the durable ledger and is checked against a fresh native read.
type JobFenceCreateAuditQuery struct {
	AuditID, Writer, WriterUID, WebhookName string
	Retained                                JobObject
}

// JobFenceCreateAuditSource is the enrolled native audit sink for the same
// cluster as the Job reader. It returns the unique terminal event matching
// the known Audit-ID and authenticated principal. An absent record or
// ambiguous match is unavailable.
type JobFenceCreateAuditSource interface {
	ReadJobFenceCreateAudit(ctx context.Context, auditID, writer, writerUID string) ([]byte, error)
}

type JobFenceCreateAuditResult string

const (
	JobFenceCreateStored            JobFenceCreateAuditResult = "created"
	JobFenceCreateCollision         JobFenceCreateAuditResult = "already-exists"
	JobFenceCreateDeniedRetainedRun JobFenceCreateAuditResult = "retained-run-denied"
)

// JobFenceCreateAuditEvidence describes the one observed dispatch and the
// independently read slot occupant. It makes no claim about future requests,
// another Audit-ID, other writers, or whether it is safe to drop retention.
type JobFenceCreateAuditEvidence struct {
	AuditID      string
	CandidateUID UID
	CompletedAt  time.Time
	Result       JobFenceCreateAuditResult
	Retained     JobObject
}

// ConfirmFenceCreateAudit joins the terminal native audit event to a Most
// Recent Job read in the pinned Namespace lifetime. Both read paths must be
// installed against the same Kubernetes authority.
func (a *JobArbiter) ConfirmFenceCreateAudit(ctx context.Context, claim JobClaim, query JobFenceCreateAuditQuery,
	source JobFenceCreateAuditSource,
) (JobFenceCreateAuditEvidence, error) {
	if err := a.validate(claim); err != nil {
		return JobFenceCreateAuditEvidence{}, err
	}
	if ctx == nil || source == nil || !validJobFenceAuditPrincipal(query.AuditID, query.Writer, query.WriterUID) ||
		!dnsSubdomain(query.WebhookName) || !visibleASCII(string(query.Retained.UID), 512) ||
		(query.Retained.Kind != JobKindRun && query.Retained.Kind != JobKindFence) {
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobQuery
	}
	ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
	defer cancel()
	if ctx.Err() != nil {
		return JobFenceCreateAuditEvidence{}, unavailable(ctx)
	}
	raw, err := source.ReadJobFenceCreateAudit(ctx, query.AuditID, query.Writer, query.WriterUID)
	if err != nil || ctx.Err() != nil {
		return JobFenceCreateAuditEvidence{}, unavailable(ctx)
	}
	evidence, err := a.readFenceCreateAudit(raw, claim, query)
	if err != nil {
		return JobFenceCreateAuditEvidence{}, err
	}
	retained, err := a.Read(ctx, claim)
	if errors.Is(err, ErrJobSlotEmpty) || ctx.Err() != nil {
		return JobFenceCreateAuditEvidence{}, unavailable(ctx)
	}
	if err != nil {
		return JobFenceCreateAuditEvidence{}, err
	}
	if retained != query.Retained {
		return JobFenceCreateAuditEvidence{}, ErrJobIdentityMismatch
	}
	evidence.Retained = retained
	return evidence, nil
}

func validJobFenceAuditPrincipal(auditID, writer, writerUID string) bool {
	id, err := uuid.Parse(auditID)
	return err == nil && id != uuid.Nil && id.String() == auditID &&
		visibleASCII(writer, 512) && visibleASCII(writerUID, 512)
}

func (a *JobArbiter) readFenceCreateAudit(raw []byte, claim JobClaim,
	query JobFenceCreateAuditQuery,
) (JobFenceCreateAuditEvidence, error) {
	var ev JobFenceCreateAuditEvidence
	var kind, version, level, stage, verb, uri string
	var received time.Time
	var actor, object, status, annotations, requestBody, responseBody, impersonated json.RawMessage
	if len(raw) > MaxMetadataAuditEventBytes || !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "stage": &stage, "verb": &verb,
		"auditID": &ev.AuditID, "requestURI": &uri, "requestReceivedTimestamp": &received, "stageTimestamp": &ev.CompletedAt,
		"user": &actor, "objectRef": &object, "responseStatus": &status, "annotations": &annotations,
		"requestObject": &requestBody, "responseObject": &responseBody, "impersonatedUser": &impersonated,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "Metadata" ||
		stage != "ResponseComplete" || verb != "create" || ev.AuditID != query.AuditID || uri != a.path ||
		received.IsZero() || ev.CompletedAt.Before(received) ||
		len(requestBody) != 0 || len(responseBody) != 0 || len(impersonated) != 0 {
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
	}
	var writer, writerUID string
	if readObject(actor, map[string]any{"username": &writer, "uid": &writerUID}) != nil ||
		writer != query.Writer || writerUID != query.WriterUID || !a.matchesFenceCreateAuditObject(object, claim) {
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
	}
	ev.Result = fenceCreateAuditResult(status, claim.Name, query.WebhookName)
	key, otherKey := JobFenceCreateAuditAnnotation, JobFenceCreateDenialAuditAnnotation
	var retainedRunUID UID
	if ev.Result == JobFenceCreateDeniedRetainedRun {
		if query.Retained.UID == "" {
			return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
		}
		key, otherKey = otherKey, key
		retainedRunUID = query.Retained.UID
	}
	var annotation string
	var conflicting json.RawMessage
	if readObject(annotations, map[string]any{
		query.WebhookName + "/" + key: &annotation, query.WebhookName + "/" + otherKey: &conflicting,
	}) != nil || len(conflicting) != 0 {
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
	}
	ev.CandidateUID = a.fenceCreateCandidate(annotation, claim, retainedRunUID)
	if ev.CandidateUID == "" {
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
	}
	switch ev.Result {
	case JobFenceCreateStored:
		if query.Retained.Kind != JobKindFence || query.Retained.UID != ev.CandidateUID {
			return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
		}
	case JobFenceCreateCollision, JobFenceCreateDeniedRetainedRun:
		if query.Retained.Kind != JobKindRun || query.Retained.UID == ev.CandidateUID {
			return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
		}
	default:
		return JobFenceCreateAuditEvidence{}, ErrInvalidJobFenceCreateAudit
	}
	return ev, nil
}

func (a *JobArbiter) matchesFenceCreateAuditObject(raw json.RawMessage, claim JobClaim) bool {
	var resource, group, version, subresource, namespace, name, uid, resourceVersion string
	return readObject(raw, map[string]any{
		"resource": &resource, "apiGroup": &group, "apiVersion": &version, "subresource": &subresource,
		"namespace": &namespace, "name": &name, "uid": &uid, "resourceVersion": &resourceVersion,
	}) == nil && resource == "jobs" && group == "batch" && version == "v1" && subresource == "" &&
		namespace == a.scope.namespace && name == claim.Name && uid == "" && resourceVersion == ""
}

func (a *JobArbiter) fenceCreateCandidate(annotation string, claim JobClaim, retainedRunUID UID) UID {
	var namespace, name, marker, image string
	var namespaceUID, candidate, retained UID
	var labels podLabels
	fields := map[string]any{
		"namespace": &namespace, "namespaceUID": &namespaceUID, "name": &name, "fenceMarker": &marker,
		"candidateUID": &candidate, "sentinelImage": &image, "matchLabels": &labels,
	}
	if retainedRunUID != "" {
		fields["retainedRunUID"] = &retained
	}
	if len(annotation) > 16<<10 || readOnlyJobFields([]byte(annotation), fields) != nil ||
		namespace != a.scope.namespace || namespaceUID != a.scope.namespaceUID || retained != retainedRunUID ||
		name != claim.Name || marker != claim.FenceMarker || image != a.sentinelImage ||
		labels == nil || !maps.Equal(labels, a.scope.matchLabels) || !visibleASCII(string(candidate), 512) {
		return ""
	}
	return candidate
}

func fenceCreateAuditResult(raw json.RawMessage, name, webhook string) JobFenceCreateAuditResult {
	var code int
	var status, reason, message string
	var details json.RawMessage
	if readObject(raw, map[string]any{
		"code": &code, "status": &status, "reason": &reason, "message": &message, "details": &details,
	}) != nil {
		return ""
	}
	switch code {
	case http.StatusCreated:
		// A successful native Job response sets the HTTP code in the audit
		// record without serializing a metav1.Status of its own.
		if status == "" && reason == "" && message == "" && len(details) == 0 {
			return JobFenceCreateStored
		}
	case http.StatusConflict:
		var group, resource, detailName string
		// Webhook rejections can carry arbitrary Status codes and reasons.
		// Require the exact native storage collision, including its message.
		if status == "Failure" && reason == "AlreadyExists" && message == "jobs.batch \""+name+"\" already exists" &&
			readOnlyJobFields(details, map[string]any{"group": &group, "kind": &resource, "name": &detailName}) == nil &&
			group == "batch" && resource == "jobs" && detailName == name {
			return JobFenceCreateCollision
		}
	case http.StatusForbidden:
		want := fmt.Sprintf("admission webhook %q denied the request: %s", webhook, JobFenceCreateRetainedRunDenialMessage)
		if status == "Failure" && reason == "Forbidden" && message == want && len(details) == 0 {
			return JobFenceCreateDeniedRetainedRun
		}
	}
	return ""
}

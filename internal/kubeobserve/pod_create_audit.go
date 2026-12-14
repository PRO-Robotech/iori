// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/google/uuid"
)

const maxPodCreateAuditBytes = 256 << 10

var ErrInvalidPodCreateAudit = errors.New("invalid Kubernetes Pod CREATE audit evidence")

// PodCreateAuditQuery pins the final validating webhook and authenticated
// creator for the observed object's installation. Supply the exact persisted
// Pod, ServiceAccount and owner in PodProvenanceQuery, without a caller digest.
type PodCreateAuditQuery struct {
	PodProvenanceQuery
	WebhookName string
	Creator     string
}

// AdmittedPodProvenance joins structural CREATE evidence to the persisted
// Pod. Runtime, placement and the current Iori fence are independent facts.
type AdmittedPodProvenance struct {
	PodProvenance
	AuditID     string
	CompletedAt time.Time
}

// GetAdmittedFromAudit accepts one Metadata audit event from the trusted
// kube-apiserver audit stream of this reader's cluster. The caller must
// authenticate that source. No audit evidence is returned until the event's
// shape matches the independently read Pod of the exact requested UID.
func (r *PodProvenanceReader) GetAdmittedFromAudit(ctx context.Context, query PodCreateAuditQuery, trustedEvent []byte) (AdmittedPodProvenance, error) {
	return r.getAdmittedFromAudit(ctx, query, trustedEvent, nil)
}

// VerifyAdmittedLaunch checks a caller's approved launch projection against
// the same persisted bytes that were matched to the authentic CREATE event.
// The verifier is trusted installation code and must not retain the raw Pod.
func (r *PodProvenanceReader) VerifyAdmittedLaunch(ctx context.Context, query PodCreateAuditQuery, trustedEvent []byte,
	verify func(json.RawMessage) error,
) (AdmittedPodProvenance, error) {
	if verify == nil {
		return AdmittedPodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	return r.getAdmittedFromAudit(ctx, query, trustedEvent, verify)
}

func (r *PodProvenanceReader) getAdmittedFromAudit(ctx context.Context, query PodCreateAuditQuery, trustedEvent []byte,
	verify func(json.RawMessage) error,
) (AdmittedPodProvenance, error) {
	if r == nil || r.http == nil {
		return AdmittedPodProvenance{}, ErrInvalidConfig
	}
	if !r.accepts(query.PodProvenanceQuery) || query.FinalCreateDigest != "" ||
		!dnsSubdomain(query.WebhookName) || !visibleASCII(query.Creator, 512) {
		return AdmittedPodProvenance{}, ErrInvalidPodProvenanceQuery
	}
	audit, err := readPodCreateAudit(trustedEvent, r.namespace, podCreateAuditSubject{
		name: query.Name, uid: query.UID, webhook: query.WebhookName, creator: query.Creator,
	})
	if err != nil {
		return AdmittedPodProvenance{}, err
	}
	persistedQuery := query.PodProvenanceQuery
	persistedQuery.FinalCreateDigest = audit.digest
	provenance, err := r.get(ctx, persistedQuery, verify)
	if err != nil {
		return AdmittedPodProvenance{}, err
	}
	return AdmittedPodProvenance{PodProvenance: provenance, AuditID: audit.id, CompletedAt: audit.completedAt}, nil
}

type podCreateAudit struct {
	id          string
	digest      string
	completedAt time.Time
}

type podCreateAuditSubject struct {
	name                         string
	uid                          UID
	webhook, creator, creatorUID string
	requireScopedDigest          bool
}

func readPodCreateAudit(raw []byte, namespace string, subject podCreateAuditSubject) (podCreateAudit, error) {
	var kind, version, level, stage, verb, requestURI string
	var audit podCreateAudit
	var receivedAt time.Time
	var actor, object, status, annotations, requestBody, responseBody, impersonated json.RawMessage
	if len(raw) > maxPodCreateAuditBytes || !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "stage": &stage, "verb": &verb,
		"auditID": &audit.id, "requestURI": &requestURI, "requestReceivedTimestamp": &receivedAt,
		"stageTimestamp": &audit.completedAt, "user": &actor, "objectRef": &object,
		"responseStatus": &status, "annotations": &annotations, "requestObject": &requestBody,
		"responseObject": &responseBody, "impersonatedUser": &impersonated,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "Metadata" ||
		stage != "ResponseComplete" || verb != "create" || receivedAt.IsZero() ||
		audit.completedAt.Before(receivedAt) || len(requestBody) != 0 || len(responseBody) != 0 || len(impersonated) != 0 {
		return podCreateAudit{}, ErrInvalidPodCreateAudit
	}
	id, err := uuid.Parse(audit.id)
	if err != nil || id == uuid.Nil || id.String() != audit.id || !podCreateAuditURI(requestURI, namespace) {
		return podCreateAudit{}, ErrInvalidPodCreateAudit
	}
	var creator, creatorUID, resource, group, objectVersion, subresource, refNamespace, name string
	var refUID UID
	var code int
	actorFields := map[string]any{"username": &creator}
	if subject.creatorUID != "" {
		actorFields["uid"] = &creatorUID
	}
	if readObject(actor, actorFields) != nil || creator != subject.creator || creatorUID != subject.creatorUID ||
		readObject(status, map[string]any{"code": &code}) != nil || code != http.StatusCreated ||
		readObject(object, map[string]any{
			"resource": &resource, "apiGroup": &group, "apiVersion": &objectVersion,
			"subresource": &subresource, "namespace": &refNamespace, "name": &name, "uid": &refUID,
		}) != nil || resource != "pods" || group != "" || (objectVersion != "" && objectVersion != "v1") ||
		subresource != "" || refNamespace != namespace || (name != "" && name != subject.name) ||
		(refUID != "" && refUID != subject.uid) {
		return podCreateAudit{}, ErrInvalidPodCreateAudit
	}
	var scoped json.RawMessage
	prefix := subject.webhook + "/"
	if readObject(annotations, map[string]any{
		prefix + podshape.AuditAnnotationKey:                            &audit.digest,
		prefix + podshape.AuditAnnotationKeyForPod(string(subject.uid)): &scoped,
	}) != nil {
		return podCreateAudit{}, ErrInvalidPodCreateAudit
	}
	// A generated-name collision can leave the first attempt's unscoped
	// annotation in the final audit event. Prefer the persisted Pod's UID key.
	if len(scoped) != 0 {
		var digest *string
		if json.Unmarshal(scoped, &digest) != nil || digest == nil {
			return podCreateAudit{}, ErrInvalidPodCreateAudit
		}
		audit.digest = *digest
	}
	if (subject.requireScopedDigest && len(scoped) == 0) || !podShapeDigest.MatchString(audit.digest) {
		return podCreateAudit{}, ErrInvalidPodCreateAudit
	}
	return audit, nil
}

func podCreateAuditURI(raw, namespace string) bool {
	uri, err := url.ParseRequestURI(raw)
	if err != nil || uri.IsAbs() || uri.Host != "" || uri.EscapedPath() != "/api/v1/namespaces/"+namespace+"/pods" {
		return false
	}
	parameters, err := url.ParseQuery(uri.RawQuery)
	if err != nil {
		return false
	}
	for name := range parameters {
		if strings.EqualFold(name, "dryRun") {
			return false
		}
	}
	return true
}

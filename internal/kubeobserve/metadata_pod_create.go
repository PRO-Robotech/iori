// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/podshape"
)

// MaxMetadataAuditEventBytes bounds the JSON record before the line delimiter.
const MaxMetadataAuditEventBytes = maxPodCreateAuditBytes

// MetadataPodCreateSelector identifies evidence in a trusted Metadata audit
// stream. The selected event still requires independent Pod verification.
type MetadataPodCreateSelector struct {
	namespace, webhook, creator string
}

func NewMetadataPodCreateSelector(webhook, namespace, creator string) (*MetadataPodCreateSelector, error) {
	if !dnsSubdomain(webhook) || !nameform.OK(namespace) || !visibleASCII(creator, 512) {
		return nil, ErrInvalidPodCreateAudit
	}
	return &MetadataPodCreateSelector{namespace: namespace, webhook: webhook, creator: creator}, nil
}

// Matches accepts only the annotation scoped to uid under the pinned webhook.
// A malformed record makes the scan inconclusive because another match could
// be hidden in that record. A complete Metadata record may be unrelated.
func (s *MetadataPodCreateSelector) Matches(raw []byte, uid UID) (bool, error) {
	var kind, version, level string
	var annotations, object, requestBody, responseBody json.RawMessage
	if len(raw) > MaxMetadataAuditEventBytes || !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "level": &level, "annotations": &annotations, "objectRef": &object,
		"requestObject": &requestBody, "responseObject": &responseBody,
	}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || level != "Metadata" ||
		len(requestBody) != 0 || len(responseBody) != 0 {
		clear(requestBody)
		clear(responseBody)
		return false, ErrInvalidPodCreateAudit
	}
	if len(annotations) == 0 {
		return false, nil
	}
	var scoped json.RawMessage
	key := s.webhook + "/" + podshape.AuditAnnotationKeyForPod(string(uid))
	if readObject(annotations, map[string]any{key: &scoped}) != nil {
		return false, ErrInvalidPodCreateAudit
	}
	if len(scoped) == 0 {
		return false, nil
	}
	var name string
	if readObject(object, map[string]any{"name": &name}) != nil {
		return false, ErrInvalidPodCreateAudit
	}
	// ObjectRef.Name is optional on generated-name CREATE. The downstream
	// check compares any supplied name with the independently observed Pod.
	_, err := readPodCreateAudit(raw, s.namespace, podCreateAuditSubject{
		name: name, uid: uid, webhook: s.webhook, creator: s.creator,
	})
	return err == nil, err
}

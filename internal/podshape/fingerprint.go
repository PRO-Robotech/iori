// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package podshape binds the final CREATE shape of a Pod to its persisted form.
package podshape

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	maxPodBytes = 4 << 20
	maxDepth    = 32
	domain      = "iori/kubernetes/v1/unbound-pod-shape\x00"

	// Bound the number of candidate fingerprints for the terminal Job check.
	maxTerminalJobPositions = 16
)

var ErrInvalidPod = errors.New("invalid Pod for template fingerprint")

// AuditAnnotationKey identifies the structural evidence in an AdmissionResponse.
const AuditAnnotationKey = "iori-structural-pod-shape-v1"

// JobTrackingFinalizer is the Kubernetes Job controller's Pod accounting finalizer.
const JobTrackingFinalizer = "batch.kubernetes.io/job-tracking"

// AuditAnnotationKeyForPod identifies one CREATE attempt within a request.
// The UID must be the canonical Pod UID used in the fingerprint.
func AuditAnnotationKeyForPod(uid string) string {
	return "iori-pod-shape-v1-" + uid
}

// FinalCreate fingerprints the unbound Pod seen by final validating admission.
// An explicitly bound Pod requires a different placement profile.
func FinalCreate(raw []byte) (string, error) {
	pod, err := canonicalPod(raw, true)
	if err != nil {
		return "", err
	}
	return fingerprint(pod)
}

// Persisted fingerprints the same shape after Kubernetes may have bound it.
// The caller independently verifies placement and the exact Pod UID.
func Persisted(raw []byte) (string, error) {
	pod, err := canonicalPod(raw, false)
	if err != nil {
		return "", err
	}
	return fingerprint(pod)
}

// MatchTerminalJobCreate matches a counted Job Pod against its original CREATE
// fingerprint by reinserting the one tracking finalizer. The caller verifies
// the terminal phase, ownership and exact Pod identity before invoking it.
func MatchTerminalJobCreate(raw []byte, approved string) (bool, error) {
	pod, err := canonicalPod(raw, false)
	if err != nil {
		return false, err
	}
	metadata := pod["metadata"].(map[string]any)
	var finalizers []any
	if value, exists := metadata["finalizers"]; exists {
		var ok bool
		finalizers, ok = value.([]any)
		if !ok {
			return false, ErrInvalidPod
		}
	}
	for _, value := range finalizers {
		if !nonemptyString(value) {
			return false, ErrInvalidPod
		}
		if value == JobTrackingFinalizer {
			return false, nil
		}
	}

	// Kubernetes appends the tracker at CREATE and removes it before counting
	// the Pod. Mutating admission may put more finalizers after it. Try the
	// last positions, keeping all other finalizers in order.
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/controller/job/job_controller.go#L1760-L1764
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/controller/job/job_controller.go#L1407-L1439
	candidate := append(finalizers, JobTrackingFinalizer)
	metadata["finalizers"] = candidate
	firstPosition := max(0, len(candidate)-maxTerminalJobPositions)
	for at := len(candidate) - 1; at >= firstPosition; at-- {
		digest, err := fingerprint(pod)
		if err != nil {
			return false, err
		}
		if digest == approved {
			return true, nil
		}
		if at > firstPosition {
			candidate[at-1], candidate[at] = candidate[at], candidate[at-1]
		}
	}
	return false, nil
}

func canonicalPod(raw []byte, create bool) (map[string]any, error) {
	if len(raw) > maxPodBytes || !utf8.Valid(raw) {
		return nil, ErrInvalidPod
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := readValue(dec, 1)
	if err != nil {
		return nil, ErrInvalidPod
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidPod
	}
	pod, ok := value.(map[string]any)
	if !ok || pod["apiVersion"] != "v1" || pod["kind"] != "Pod" {
		return nil, ErrInvalidPod
	}
	metadata, ok := pod["metadata"].(map[string]any)
	spec, specOK := pod["spec"].(map[string]any)
	if !ok || !specOK || len(spec) == 0 || metadata["deletionTimestamp"] != nil ||
		!nonemptyString(metadata["name"]) || !nonemptyString(metadata["namespace"]) {
		return nil, ErrInvalidPod
	}
	rawUID, _ := metadata["uid"].(string)
	objectUID, err := uuid.Parse(rawUID)
	if err != nil || objectUID == uuid.Nil || objectUID.String() != rawUID {
		return nil, ErrInvalidPod
	}
	if rawNode, exists := spec["nodeName"]; exists {
		node, ok := rawNode.(string)
		if !ok || (create && node != "") {
			return nil, ErrInvalidPod
		}
	}
	delete(spec, "nodeName")
	delete(pod, "status")
	delete(metadata, "managedFields")
	delete(metadata, "resourceVersion")
	delete(metadata, "creationTimestamp")
	return pod, nil
}

func fingerprint(pod map[string]any) (string, error) {
	canonical, err := json.Marshal(pod)
	if err != nil {
		return "", ErrInvalidPod
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	_, _ = digest.Write(canonical)
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

func nonemptyString(value any) bool {
	text, ok := value.(string)
	return ok && text != ""
}

// Keep numeric tokens lossless and reject duplicate object names before
// json.Marshal sorts object keys. Array order and field presence are retained.
func readValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrInvalidPod
	}
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		fields := make(map[string]any)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, ErrInvalidPod
			}
			if _, duplicate := fields[name]; duplicate {
				return nil, ErrInvalidPod
			}
			value, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			fields[name] = value
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrInvalidPod
		}
		return fields, nil
	case json.Delim('['):
		items := []any{}
		for dec.More() {
			item, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrInvalidPod
		}
		return items, nil
	default:
		if _, delimiter := token.(json.Delim); delimiter {
			return nil, ErrInvalidPod
		}
		return token, nil
	}
}

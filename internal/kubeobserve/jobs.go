// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

// JobObservation projects native Kubernetes fields for the external Job
// owner. The owner establishes the execution outcome and its durable evidence.
type JobObservation struct {
	Name              string
	Namespace         string
	NamespaceUID      UID
	UID               UID
	ResourceVersion   ResourceVersion
	DeletionTimestamp *time.Time
	Suspend           *bool
	Active            int32
	Succeeded         int32
	Failed            int32
	Terminating       int32
	UncountedPods     int
	StartTime         *time.Time
	CompletionTime    *time.Time
	Conditions        []JobCondition
}

type JobCondition struct {
	Type               string
	Status             string
	LastTransitionTime *time.Time
}

type jobJSON struct {
	JobObservation
	labels        podLabels
	commandMarker string
}

func decodeJobObservation(raw []byte, commandAnnotation string) (jobJSON, error) {
	var kind, version string
	var metadata, spec, status json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec, "status": &status,
	}) != nil || kind != "Job" || version != "batch/v1" {
		return jobJSON{}, ErrInvalidResponse
	}
	var job jobJSON
	if err := job.readMetadata(metadata, commandAnnotation); err != nil {
		return jobJSON{}, err
	}
	if err := readObject(spec, map[string]any{"suspend": &job.Suspend}); err != nil {
		return jobJSON{}, err
	}
	if len(status) != 0 {
		if err := job.readStatus(status); err != nil {
			return jobJSON{}, err
		}
	}
	return job, nil
}

func (j *jobJSON) readMetadata(raw []byte, commandAnnotation string) error {
	var annotations json.RawMessage
	if err := readObject(raw, map[string]any{
		"name": &j.Name, "namespace": &j.Namespace, "uid": &j.UID, "resourceVersion": &j.ResourceVersion,
		"labels": &j.labels, "annotations": &annotations, "deletionTimestamp": &j.DeletionTimestamp,
	}); err != nil || !dnsSubdomain(j.Name) || !nameform.OK(j.Namespace) ||
		!visibleASCII(string(j.UID), 512) || !validVersion(j.ResourceVersion) {
		return ErrInvalidResponse
	}

	if len(annotations) == 0 {
		return nil
	}
	return readMembers(annotations, func(key string, value json.RawMessage) error {
		if key != commandAnnotation {
			return nil
		}
		var marker *string
		if err := json.Unmarshal(value, &marker); err != nil || marker == nil {
			return ErrInvalidResponse
		}
		j.commandMarker = *marker
		return nil
	})
}

func (j *jobJSON) readStatus(raw []byte) error {
	var conditions []jobConditionJSON
	var uncounted json.RawMessage
	if err := readObject(raw, map[string]any{
		"active": &j.Active, "succeeded": &j.Succeeded, "failed": &j.Failed,
		"terminating": &j.Terminating, "uncountedTerminatedPods": &uncounted,
		"startTime": &j.StartTime, "completionTime": &j.CompletionTime, "conditions": &conditions,
	}); err != nil || j.Active < 0 || j.Succeeded < 0 || j.Failed < 0 || j.Terminating < 0 {
		return ErrInvalidResponse
	}
	if len(uncounted) != 0 {
		var succeeded, failed []UID
		if err := readObject(uncounted, map[string]any{"succeeded": &succeeded, "failed": &failed}); err != nil {
			return err
		}
		j.UncountedPods = len(succeeded) + len(failed)
	}
	seen := make(map[string]struct{}, len(conditions))
	for _, condition := range conditions {
		if _, duplicate := seen[condition.Type]; duplicate {
			return ErrInvalidResponse
		}
		seen[condition.Type] = struct{}{}
		j.Conditions = append(j.Conditions, condition.JobCondition)
	}
	return nil
}

type jobConditionJSON struct{ JobCondition }

func (c *jobConditionJSON) UnmarshalJSON(raw []byte) error {
	if err := readObject(raw, map[string]any{
		"type": &c.Type, "status": &c.Status, "lastTransitionTime": &c.LastTransitionTime,
	}); err != nil || !visibleASCII(c.Type, 512) {
		return ErrInvalidResponse
	}
	switch c.Status {
	case "True", "False", "Unknown":
		return nil
	default:
		return ErrInvalidResponse
	}
}

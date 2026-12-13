// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
)

type objectMetadata struct {
	Name          string            `json:"name"`
	Namespace     string            `json:"namespace"`
	UID           string            `json:"uid"`
	GenerateName  string            `json:"generateName"`
	Labels        map[string]string `json:"labels"`
	Annotations   map[string]string `json:"annotations"`
	Finalizers    []string          `json:"finalizers"`
	Owners        []json.RawMessage `json:"ownerReferences"`
	DeletedAt     *string           `json:"deletionTimestamp"`
	DeletionGrace *int64            `json:"deletionGracePeriodSeconds"`
}

type object struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Metadata   objectMetadata  `json:"metadata"`
	Spec       json.RawMessage `json:"spec"`
	Status     json.RawMessage `json:"status"`
}

func (m objectMetadata) deleting() bool {
	return m.DeletedAt != nil || m.DeletionGrace != nil
}

func decodeObject(raw json.RawMessage, apiVersion, kind, namespace, name string) (object, bool) {
	var o object
	ok := json.Unmarshal(raw, &o) == nil && o.APIVersion == apiVersion && o.Kind == kind &&
		o.Metadata.Name != "" && (name == "" || o.Metadata.Name == name) && o.Metadata.Namespace == namespace
	return o, ok
}

func absent(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

func sameNonStatusObject(old, updated json.RawMessage) bool {
	obj := func(raw json.RawMessage) map[string]any {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var doc map[string]any
		if dec.Decode(&doc) != nil {
			return nil
		}
		meta, ok := doc["metadata"].(map[string]any)
		if !ok {
			return nil
		}
		// These fields are maintained by Kubernetes for writes on /status.
		delete(meta, "resourceVersion")
		delete(meta, "managedFields")
		delete(doc, "status")
		return doc
	}
	before := obj(old)
	return before != nil && reflect.DeepEqual(before, obj(updated))
}

func (h *handler) validateNamespace(req request) *status {
	switch req.Operation {
	case "DELETE":
		if req.SubResource != "" || !absent(req.Object) {
			return badRequest("invalid Namespace delete operation")
		}
	case "UPDATE":
		if req.SubResource != "" && req.SubResource != "status" && req.SubResource != "finalize" {
			return badRequest("unsupported Namespace subresource")
		}
	default:
		return badRequest("unsupported Namespace admission operation")
	}
	old, ok := decodeObject(req.OldObject, "v1", "Namespace", "", req.Name)
	// The apiserver reports the URL namespace for named Namespace requests,
	// while metadata.namespace on the cluster-scoped object remains empty.
	if !ok || (req.Namespace != "" && req.Namespace != old.Metadata.Name) {
		return badRequest("invalid old Namespace")
	}
	if req.Operation == "DELETE" {
		if old.Metadata.Name == h.cfg.Namespace {
			return forbidden("the Job arbitration namespace is retained")
		}
		return nil
	}
	updated, ok := decodeObject(req.Object, "v1", "Namespace", "", old.Metadata.Name)
	if !ok {
		return badRequest("invalid updated Namespace")
	}
	if old.Metadata.Name != h.cfg.Namespace {
		return nil
	}
	if req.SubResource == "finalize" || !pinnedNamespace(old, h.cfg.NamespaceUID) ||
		!pinnedNamespace(updated, h.cfg.NamespaceUID) || !sameNamespaceRetention(old, updated) {
		return forbidden("the Job arbitration namespace lifetime is immutable")
	}
	return nil
}

func pinnedNamespace(o object, uid string) bool {
	var state struct {
		Phase string `json:"phase"`
	}
	return o.Metadata.UID == uid && !o.Metadata.deleting() &&
		o.Metadata.GenerateName == "" && json.Unmarshal(o.Status, &state) == nil && state.Phase == "Active"
}

func sameNamespaceRetention(old, updated object) bool {
	type namespaceSpec struct {
		Finalizers []string `json:"finalizers"`
	}
	var before, after namespaceSpec
	return json.Unmarshal(old.Spec, &before) == nil && json.Unmarshal(updated.Spec, &after) == nil &&
		slices.Equal(before.Finalizers, after.Finalizers) &&
		slices.Equal(old.Metadata.Finalizers, updated.Metadata.Finalizers) &&
		reflect.DeepEqual(old.Metadata.Owners, updated.Metadata.Owners)
}

func (h *handler) validateJob(ctx context.Context, req request) (map[string]string, *status) {
	if !namespaceName.MatchString(req.Namespace) {
		return nil, badRequest("invalid Job namespace")
	}
	switch req.Operation {
	case "CREATE":
		if req.SubResource != "" || !absent(req.OldObject) {
			return nil, badRequest("invalid Job create operation")
		}
	case "UPDATE":
		if req.SubResource != "" && req.SubResource != "status" {
			return nil, badRequest("unsupported Job subresource")
		}
	case "DELETE":
		if req.SubResource != "" || !absent(req.Object) {
			return nil, badRequest("invalid Job delete operation")
		}
	default:
		return nil, badRequest("unsupported Job admission operation")
	}

	// For DELETE collection Kubernetes passes each old object to admission.
	// Using the actual name also covers generated names on CREATE.
	raw := req.Object
	if req.Operation == "DELETE" {
		raw = req.OldObject
	}
	job, ok := decodeObject(raw, "batch/v1", "Job", req.Namespace, req.Name)
	if !ok {
		return nil, badRequest("invalid Job object")
	}
	if req.Operation == "UPDATE" {
		if _, ok := decodeObject(req.OldObject, "batch/v1", "Job", req.Namespace, job.Metadata.Name); !ok {
			return nil, badRequest("invalid old Job")
		}
	}
	if req.Namespace != h.cfg.Namespace || !strings.HasPrefix(job.Metadata.Name, reservedPrefix) {
		if req.Namespace == h.cfg.Namespace && req.Operation == "CREATE" && req.User.Username == h.cfg.Writer.Username {
			return nil, forbidden("the Job writer can only create reserved names")
		}
		return nil, nil
	}

	switch req.Operation {
	case "DELETE":
		return nil, forbidden("a reserved Job name is retained")
	case "UPDATE":
		if req.SubResource != "status" || req.User != h.cfg.StatusWriter {
			return nil, forbidden("a reserved Job is immutable")
		}
		if !h.validStatusUpdate(req.OldObject, req.Object, job) {
			return nil, forbidden("the Job status update affects immutable state")
		}
		return nil, nil
	default:
		if req.User != h.cfg.Writer || req.DryRun {
			return nil, forbidden("the reserved Job requires a live request from its writer")
		}
		return h.validateCreate(ctx, req, job)
	}
}

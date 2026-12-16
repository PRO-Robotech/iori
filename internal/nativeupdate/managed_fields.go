// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeupdate

import (
	"maps"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	pathSeparator  = "\x00"
	annotationPath = "f:metadata" + pathSeparator + "f:annotations" + pathSeparator + "f:"
	gatePath       = annotationPath + kubeobserve.WorkloadGateAnnotation
	commandPath    = annotationPath + kubeobserve.WorkloadCommandAnnotation
	replicasPath   = "f:spec" + pathSeparator + "f:replicas"
	templatePath   = "f:spec" + pathSeparator + "f:template"
)

type fieldManager struct {
	name, operation, apiVersion, subresource string
}

type fieldOwnership struct {
	timestamp string
	paths     map[string]bool
}

// Kubernetes may transfer ownership of the effect's changed fields to the
// effect manager. For every manager the rest of its ownership stays fixed.
// An unrelated manager can lose effect fields, and cannot acquire any field.
func managedFieldsMatch(old, updated any, manager string, patch workloadfence.Patch) bool {
	previous, ok := decodeManagedFields(old)
	if !ok {
		return false
	}
	current, ok := decodeManagedFields(updated)
	if !ok {
		return false
	}
	effect := fieldManager{name: manager, operation: "Update", apiVersion: "apps/v1"}
	marker := gatePath
	if patch.Workload != nil {
		marker = commandPath
	}
	if !current[effect].paths[marker] || current[effect].timestamp == "" {
		return false
	}
	for identity := range current {
		if identity != effect {
			if _, exists := previous[identity]; !exists {
				return false
			}
		}
	}
	for identity, before := range previous {
		after, exists := current[identity]
		if identity.subresource != "" {
			if !exists || before.timestamp != after.timestamp || !maps.Equal(before.paths, after.paths) {
				return false
			}
			continue
		}
		if exists && identity != effect && before.timestamp != after.timestamp {
			return false
		}
		for path := range before.paths {
			if !after.paths[path] && !effectPath(path, patch) {
				return false
			}
		}
		for path := range after.paths {
			if !before.paths[path] && (identity != effect || !effectPath(path, patch)) {
				return false
			}
		}
	}
	if _, exists := previous[effect]; !exists {
		for path := range current[effect].paths {
			if !effectPath(path, patch) {
				return false
			}
		}
	}
	return true
}

func effectPath(path string, patch workloadfence.Patch) bool {
	if patch.Workload == nil {
		return path == gatePath
	}
	return path == commandPath || path == replicasPath || path == templatePath || strings.HasPrefix(path, templatePath+pathSeparator)
}

func decodeManagedFields(raw any) (map[fieldManager]fieldOwnership, bool) {
	entries, ok := raw.([]any)
	if !ok || len(entries) == 0 {
		return nil, false
	}
	out := make(map[fieldManager]fieldOwnership, len(entries))
	for _, value := range entries {
		entry, ok := value.(object)
		if !ok || entry["fieldsType"] != "FieldsV1" {
			return nil, false
		}
		for field, value := range entry {
			switch field {
			case "manager", "operation", "apiVersion", "time", "subresource":
				if _, ok := value.(string); !ok {
					return nil, false
				}
			case "fieldsType", "fieldsV1":
			default:
				return nil, false
			}
		}
		text := func(field string) string {
			result, _ := entry[field].(string)
			return result
		}
		identity := fieldManager{text("manager"), text("operation"), text("apiVersion"), text("subresource")}
		if identity.name == "" || (identity.operation != "Apply" && identity.operation != "Update") || identity.apiVersion == "" {
			return nil, false
		}
		if _, duplicate := out[identity]; duplicate {
			return nil, false
		}
		timestamp := text("time")
		if timestamp != "" {
			t, err := time.Parse(time.RFC3339, timestamp)
			if err != nil || t.IsZero() || t.UTC().Format(time.RFC3339) != timestamp {
				return nil, false
			}
		}
		tree, _ := entry["fieldsV1"].(object)
		paths := make(map[string]bool)
		if !flattenOwnership(tree, "", paths) || len(paths) == 0 {
			return nil, false
		}
		out[identity] = fieldOwnership{timestamp, paths}
	}
	return out, true
}

func flattenOwnership(tree object, prefix string, paths map[string]bool) bool {
	if len(tree) == 0 {
		if prefix == "" {
			return false
		}
		paths[prefix] = true
		return true
	}
	for key, raw := range tree {
		child, ok := raw.(object)
		if !ok || strings.Contains(key, pathSeparator) {
			return false
		}
		if key == "." {
			if prefix == "" || len(child) != 0 {
				return false
			}
			paths[prefix] = true
			continue
		}
		if len(key) < 3 || key[1] != ':' || !strings.ContainsRune("fkvi", rune(key[0])) {
			return false
		}
		path := key
		if prefix != "" {
			path = prefix + pathSeparator + key
		}
		if !flattenOwnership(child, path, paths) {
			return false
		}
	}
	return true
}

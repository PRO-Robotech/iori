// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"fmt"
	"maps"
	"reflect"
)

type managedHTTPSFieldOwner struct {
	manager, operation, version, subresource string
}

type managedHTTPSFieldOwnership struct {
	otherFields map[string]any
	portFields  map[string]any
	time        string
}

// Server-side ownership follows Kubernetes' schema. The Service port is a
// list-map key and NetworkPolicy ingress and HTTPRoute rules are lists that may
// be atomic. The only permitted ownership transfer is under that port's
// container; the object comparison independently restricts all values.
func managedHTTPSPortOwnership(a ManagedHTTPSUpdateAttempt, old, updated any) bool {
	field := map[string]string{"Service": "f:ports", "NetworkPolicy": "f:ingress", "HTTPRoute": "f:rules"}[a.Kind]
	before, ok := managedHTTPSReadOwnership(old, field)
	if !ok {
		return false
	}
	after, ok := managedHTTPSReadOwnership(updated, field)
	if !ok {
		return false
	}
	writer := managedHTTPSFieldOwner{manager: ManagedHTTPSUpdateFieldManager, operation: "Update", version: a.APIVersion}
	effect := after[writer]
	if !reflect.DeepEqual(effect.portFields, managedHTTPSChangedFields(a.Kind, a.AfterPort)) ||
		len(effect.otherFields) != 0 || !managedHTTPSAdmissionTimestamp(effect.time) {
		return false
	}
	if previous, exists := before[writer]; exists && (len(previous.otherFields) != 0 ||
		!reflect.DeepEqual(previous.portFields, managedHTTPSChangedFields(a.Kind, a.BeforePort))) {
		return false
	}
	for owner, previous := range before {
		if owner == writer {
			continue
		}
		current, exists := after[owner]
		if !reflect.DeepEqual(previous.otherFields, current.otherFields) ||
			(exists && previous.time != current.time) ||
			(current.portFields != nil && !managedHTTPSOwnershipSubset(previous.portFields, current.portFields)) {
			return false
		}
	}
	for owner := range after {
		if _, existed := before[owner]; owner != writer && !existed {
			return false
		}
	}
	return true
}

func managedHTTPSChangedFields(kind string, port uint16) map[string]any {
	if kind != "Service" {
		return map[string]any{}
	}
	// The structural Service schema keys ports by number and protocol. A
	// changed key creates a new list item, owning its presence and fields.
	key := fmt.Sprintf("k:{\"port\":%d,\"protocol\":\"TCP\"}", port)
	return map[string]any{key: map[string]any{
		".": map[string]any{}, "f:name": map[string]any{}, "f:port": map[string]any{},
		"f:protocol": map[string]any{}, "f:targetPort": map[string]any{},
	}}
}

func managedHTTPSReadOwnership(raw any, portField string) (map[managedHTTPSFieldOwner]managedHTTPSFieldOwnership, bool) {
	rows, ok := raw.([]any)
	if !ok || len(rows) == 0 {
		return nil, false
	}
	owners := make(map[managedHTTPSFieldOwner]managedHTTPSFieldOwnership, len(rows))
	for _, row := range rows {
		entry, _ := row.(map[string]any)
		text := func(key string) string {
			value, _ := entry[key].(string)
			return value
		}
		owner := managedHTTPSFieldOwner{text("manager"), text("operation"), text("apiVersion"), text("subresource")}
		fields, _ := entry["fieldsV1"].(map[string]any)
		if owner.manager == "" || owner.version == "" || (owner.operation != "Apply" && owner.operation != "Update") ||
			entry["fieldsType"] != "FieldsV1" || len(fields) == 0 {
			return nil, false
		}
		for key, value := range entry {
			switch key {
			case "manager", "operation", "apiVersion", "subresource", "time":
				if _, stringValue := value.(string); !stringValue {
					return nil, false
				}
			case "fieldsType", "fieldsV1":
			default:
				return nil, false
			}
		}
		if _, duplicate := owners[owner]; duplicate {
			return nil, false
		}
		var port map[string]any
		if spec, specMap := fields["f:spec"].(map[string]any); owner.subresource == "" && specMap {
			if value, exists := spec[portField]; exists {
				port, ok = value.(map[string]any)
				if !ok {
					return nil, false
				}
				fields, spec = maps.Clone(fields), maps.Clone(spec)
				delete(spec, portField)
				if len(spec) == 0 {
					delete(fields, "f:spec")
				} else {
					fields["f:spec"] = spec
				}
			}
		}
		if len(fields) == 0 {
			fields = nil
		}
		owners[owner] = managedHTTPSFieldOwnership{otherFields: fields, portFields: port, time: text("time")}
	}
	return owners, true
}

func managedHTTPSOwnershipSubset(before, after map[string]any) bool {
	if before == nil {
		return false
	}
	// FieldsV1 encodes ownership of the containing node as "." while
	// children are present, or as an empty tree when they are transferred.
	if len(after) == 0 && len(before) != 0 {
		marker, ownsNode := before["."].(map[string]any)
		return ownsNode && len(marker) == 0
	}
	for key, value := range after {
		oldChild, oldOK := before[key].(map[string]any)
		newChild, newOK := value.(map[string]any)
		if !oldOK || !newOK || !managedHTTPSOwnershipSubset(oldChild, newChild) {
			return false
		}
	}
	return true
}

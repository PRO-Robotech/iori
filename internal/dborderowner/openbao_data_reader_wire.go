// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"encoding/json"
	"strings"
	"time"
)

func decodeOpenBaoDatabaseData(raw []byte, key string) string {
	root := openBaoBindingEnrollmentObject(raw)
	requestID, _ := root["request_id"].(string)
	if !openBaoBindingFields(root, "request_id", "lease_id", "lease_duration", "renewable", "auth", "wrap_info", "warnings", "mount_type", "data") ||
		!openBaoBindingIssuerResponse.MatchString(requestID) || requestID == "00000000-0000-0000-0000-000000000000" ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["auth"] != nil || root["wrap_info"] != nil || !openBaoBindingEmptyArray(root["warnings"]) ||
		(root["mount_type"] != nil && root["mount_type"] != "kv") {
		return ""
	}
	data, _ := root["data"].(map[string]any)
	metadata, _ := data["metadata"].(map[string]any)
	custom, customObject := metadata["custom_metadata"].(map[string]any)
	if !openBaoBindingFields(data, "data", "metadata") ||
		!openBaoBindingFields(metadata, "created_time", "deletion_time", "destroyed", "custom_metadata", "version") ||
		metadata["version"] != json.Number(openBaoDatabaseDataVersion) || metadata["destroyed"] != false || metadata["deletion_time"] != "" ||
		(metadata["custom_metadata"] != nil && (!customObject || len(custom) != 0)) {
		return ""
	}
	created, _ := metadata["created_time"].(string)
	createdAt, err := time.Parse(time.RFC3339Nano, created)
	if err != nil || createdAt.IsZero() {
		return ""
	}
	values, _ := data["data"].(map[string]any)
	keys := (Publication{}).Keys()
	if len(values) != len(keys) {
		return ""
	}
	for _, field := range keys {
		value, ok := values[field].(string)
		if !ok || value == "" || strings.ContainsRune(value, 0) {
			return ""
		}
	}
	value, _ := values[key].(string)
	return value
}

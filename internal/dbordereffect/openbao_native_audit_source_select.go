// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

func selectOpenBaoNativeAudit(ctx context.Context, raw []byte, query OpenBaoBindingAuditQuery) [][]byte {
	count := make(map[string]uint8)
	records := make([][]byte, 0, 2)
	var selectedID string
	var opening openBaoBindingAuditFrame
	for len(raw) != 0 {
		if ctx.Err() != nil {
			return nil
		}
		line, rest, terminated := bytes.Cut(raw, []byte{'\n'})
		if !terminated || len(line) > maxOpenBaoBindingAuditRecord {
			return nil
		}
		raw = rest
		event := jsonObject(line)
		kind, _ := event["type"].(string)
		request, _ := event["request"].(map[string]any)
		id, hasID := request["id"].(string)
		if (kind != "request" && kind != "response") || request == nil || auditTime(event["time"]).IsZero() ||
			(request["id"] != nil && !hasID) {
			return nil
		}
		// Internal OpenBao operations can have empty or non-UUID IDs.
		// Count all records for UUIDs before applying either selector.
		if openBaoRequestID.MatchString(id) && count[id] < 3 {
			count[id]++
		}
		selected, valid := selectOpenBaoNativeAuditRequest(event, request, query)
		if !valid {
			return nil
		}
		if !selected {
			continue
		}
		if len(records) == 2 || (selectedID != "" && selectedID != id) ||
			(len(records) == 0 && kind != "request") || (len(records) == 1 && kind != "response") {
			return nil
		}
		frame, ok := parseOpenBaoBindingAuditFrame(line, query, kind)
		if !ok {
			return nil
		}
		if len(records) == 0 {
			opening = frame
		} else if frame.operation != opening.operation || frame.at.Before(opening.at) || !matchesOpenBaoNativeAuditData(opening, frame) {
			return nil
		}
		record := projectOpenBaoNativeAuditRecord(frame, query, kind)
		if record == nil {
			return nil
		}
		records = append(records, record)
		selectedID = id
	}
	if len(records) != 2 || count[selectedID] != 2 {
		return nil
	}
	return records
}

func selectOpenBaoNativeAuditRequest(event, request map[string]any, query OpenBaoBindingAuditQuery) (selected, valid bool) {
	auth, _ := event["auth"].(map[string]any)
	requestAccessor, requestAccessorOK := request["client_token_accessor"].(string)
	authAccessor, authAccessorOK := auth["accessor"].(string)
	headers, _ := request["headers"].(map[string]any)
	if (event["auth"] != nil && auth == nil) || (request["headers"] != nil && headers == nil) ||
		(request["client_token_accessor"] != nil && !requestAccessorOK) || (auth["accessor"] != nil && !authAccessorOK) {
		return false, false
	}
	for name, header := range headers {
		if !strings.EqualFold(name, OpenBaoEffectRequestHeader) {
			continue
		}
		values, ok := header.([]any)
		if !ok {
			return false, false
		}
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return false, false
			}
			selected = selected || text == query.CorrelationHash
		}
	}
	return selected || requestAccessor == query.AccessorHash || authAccessor == query.AccessorHash, true
}

func matchesOpenBaoNativeAuditData(opening, closing openBaoBindingAuditFrame) bool {
	if closing.request["data"] == nil {
		return true
	}
	ca, dsn, ok := openBaoCASZeroRequest(closing.request["data"])
	openingCA, openingDSN, openingOK := openBaoCASZeroRequest(opening.request["data"])
	return ok && openingOK && ca == openingCA && dsn == openingDSN
}

// Only fields consumed by the observer leave the source. The original frame
// and payload must pass validation before auxiliary fields are discarded.
func projectOpenBaoNativeAuditRecord(frame openBaoBindingAuditFrame, query OpenBaoBindingAuditQuery, kind string) []byte {
	request := map[string]any{
		"id": frame.id, "operation": frame.operation, "path": frame.request["path"],
		"mount_type": frame.request["mount_type"], "mount_accessor": frame.request["mount_accessor"],
		"client_token_accessor": frame.request["client_token_accessor"],
		"headers":               map[string][]string{OpenBaoEffectRequestHeader: {query.CorrelationHash}},
	}
	// The native namespace may include auxiliary fields. Only the checked
	// ID and path are used by the observer.
	namespace := map[string]string{"id": query.Source.NamespaceID}
	if query.Target.Vault.Namespace != "" {
		namespace["path"] = query.Target.Vault.Namespace + "/"
	}
	request["namespace"] = namespace
	if data := frame.request["data"]; kind == "request" || data != nil {
		if _, _, ok := openBaoCASZeroRequest(data); !ok {
			return nil
		}
		request["data"] = data
	}
	event := map[string]any{"type": kind, "time": frame.at.UTC().Format(time.RFC3339Nano), "request": request}
	if kind == "response" {
		data, _, ok := openBaoCASZeroResponse(frame.response)
		if !ok {
			return nil
		}
		event["response"] = map[string]any{"data": data}
	}
	projected, err := json.Marshal(event)
	if err != nil {
		return nil
	}
	return projected
}

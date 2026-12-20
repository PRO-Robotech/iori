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

type openBaoNativeAuditPair struct {
	opening openBaoBindingAuditFrame
	closing openBaoBindingAuditFrame
}

func selectOpenBaoNativeAudit(ctx context.Context, raw []byte, query OpenBaoBindingAuditQuery,
	minimumOffset int,
) (openBaoNativeAuditPair, bool) {
	count := make(map[string]uint8)
	var pair openBaoNativeAuditPair
	size := len(raw)
	for len(raw) != 0 {
		if ctx.Err() != nil {
			return openBaoNativeAuditPair{}, false
		}
		offset := size - len(raw)
		line, rest, terminated := bytes.Cut(raw, []byte{'\n'})
		if !terminated || len(line) > maxOpenBaoBindingAuditRecord {
			return openBaoNativeAuditPair{}, false
		}
		raw = rest
		event := jsonObject(line)
		kind, _ := event["type"].(string)
		request, _ := event["request"].(map[string]any)
		id, hasID := request["id"].(string)
		if (kind != "request" && kind != "response") || request == nil || auditTime(event["time"]).IsZero() ||
			(request["id"] != nil && !hasID) {
			return openBaoNativeAuditPair{}, false
		}
		// Internal OpenBao operations can have empty or non-UUID IDs.
		// Count all records for UUIDs before applying either selector.
		if openBaoRequestID.MatchString(id) && count[id] < 3 {
			count[id]++
		}
		selected, valid := selectOpenBaoNativeAuditRequest(event, request, query)
		if !valid {
			return openBaoNativeAuditPair{}, false
		}
		if !selected {
			continue
		}
		if offset < minimumOffset || pair.closing.id != "" ||
			(pair.opening.id == "" && kind != "request") || (pair.opening.id != "" && (kind != "response" || id != pair.opening.id)) {
			return openBaoNativeAuditPair{}, false
		}
		frame, ok := parseOpenBaoBindingAuditFrame(line, query, kind)
		if !ok {
			return openBaoNativeAuditPair{}, false
		}
		if kind == "request" {
			if _, _, ok := openBaoCASZeroRequest(frame.request["data"]); !ok {
				return openBaoNativeAuditPair{}, false
			}
			pair.opening = frame
		} else {
			if _, _, ok := openBaoCASZeroResponse(frame.response); !ok || frame.operation != pair.opening.operation ||
				frame.at.Before(pair.opening.at) || !matchesOpenBaoNativeAuditData(pair.opening, frame) {
				return openBaoNativeAuditPair{}, false
			}
			pair.closing = frame
		}
	}
	if pair.closing.id == "" || count[pair.opening.id] != 2 {
		return openBaoNativeAuditPair{}, false
	}
	return pair, true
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

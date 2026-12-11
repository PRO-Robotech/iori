// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const maxOpenBaoBindingAuditRecord = 64 << 10

var openBaoAuditHMAC = regexp.MustCompile(`^hmac-sha256:[a-f0-9]{64}$`)

func auditHMAC(value string) bool { return openBaoAuditHMAC.MatchString(value) }

type auditedOpenBaoBinding struct {
	id, caHash, dsnHash, createdHash string
	requestedAt, completedAt         time.Time
}

type openBaoBindingAuditFrame struct {
	id, operation string
	at            time.Time
	request       map[string]any
	response      map[string]any
}

func correlateOpenBaoBindingAudit(records [][]byte, query OpenBaoBindingAuditQuery, dispatch dborderowner.EffectDispatch,
	issuance OpenBaoBindingIssuance, skew time.Duration, now time.Time,
) (auditedOpenBaoBinding, bool) {
	var audit auditedOpenBaoBinding
	if len(records) != 2 {
		return audit, false
	}
	request, ok := parseOpenBaoBindingAuditFrame(records[0], query, "request")
	if !ok {
		return audit, false
	}
	response, ok := parseOpenBaoBindingAuditFrame(records[1], query, "response")
	if !ok || response.id != request.id || response.operation != request.operation ||
		response.at.Before(request.at) || response.at.After(now.Add(skew)) ||
		request.at.Add(-skew).Before(dispatch.ConsumedAt) ||
		!request.at.Add(skew).Before(dispatch.Permit.ExpiresAt) || !request.at.Add(skew).Before(issuance.ExpiresAt) {
		return audit, false
	}
	ca, dsn, ok := openBaoCASZeroRequest(request.request["data"])
	if !ok {
		return audit, false
	}
	if data := response.request["data"]; data != nil {
		responseCA, responseDSN, ok := openBaoCASZeroRequest(data)
		if !ok || responseCA != ca || responseDSN != dsn {
			return audit, false
		}
	}
	if response.response["auth"] != nil || response.response["wrap_info"] != nil || !emptyString(response.response["error"]) ||
		response.response["errors"] != nil {
		return audit, false
	}
	data, _ := response.response["data"].(map[string]any)
	created, _ := data["created_time"].(string)
	deletion, _ := data["deletion_time"].(string)
	if !fields(data, "created_time", "custom_metadata", "deletion_time", "destroyed", "version") ||
		!auditHMAC(created) || data["custom_metadata"] != nil || data["destroyed"] != false ||
		(!emptyString(data["deletion_time"]) && !auditHMAC(deletion)) ||
		data["version"] != json.Number("1") {
		return audit, false
	}
	return auditedOpenBaoBinding{id: request.id, caHash: ca, dsnHash: dsn, createdHash: created,
		requestedAt: request.at, completedAt: response.at}, true
}

func parseOpenBaoBindingAuditFrame(raw []byte, query OpenBaoBindingAuditQuery, kind string) (openBaoBindingAuditFrame, bool) {
	var frame openBaoBindingAuditFrame
	if len(raw) == 0 || len(raw) > maxOpenBaoBindingAuditRecord {
		return frame, false
	}
	event := jsonObject(raw)
	if event["type"] != kind || !emptyString(event["error"]) || event["errors"] != nil {
		return frame, false
	}
	frame.at = auditTime(event["time"])
	frame.request, _ = event["request"].(map[string]any)
	frame.response, _ = event["response"].(map[string]any)
	frame.id, _ = frame.request["id"].(string)
	frame.operation, _ = frame.request["operation"].(string)
	auth, authObject := event["auth"].(map[string]any)
	namespace, _ := frame.request["namespace"].(map[string]any)
	if frame.at.IsZero() || !openBaoRequestID.MatchString(frame.id) ||
		frame.id == "00000000-0000-0000-0000-000000000000" || frame.id == query.BrokerRequestID ||
		(frame.operation != "create" && frame.operation != "update") ||
		frame.request["path"] != query.Target.Binding.Reference.Path || frame.request["mount_type"] != "kv" ||
		frame.request["mount_accessor"] != query.Source.MountAccessor ||
		frame.request["client_token_accessor"] != query.AccessorHash ||
		(event["auth"] != nil && !authObject) ||
		(auth["accessor"] != nil && auth["accessor"] != query.AccessorHash) ||
		namespace["id"] != query.Source.NamespaceID || !openBaoAuditNamespacePath(namespace["path"], query.Target.Vault.Namespace) ||
		!openBaoAuditCorrelation(frame.request["headers"], query.CorrelationHash) {
		return frame, false
	}
	if kind == "request" {
		return frame, event["response"] == nil
	}
	return frame, frame.response != nil
}

func openBaoAuditNamespacePath(raw any, expected string) bool {
	if expected == "" {
		return emptyString(raw)
	}
	return raw == expected+"/"
}

func openBaoAuditCorrelation(raw any, expected string) bool {
	headers, _ := raw.(map[string]any)
	found := false
	for name, raw := range headers {
		if !strings.EqualFold(name, OpenBaoEffectRequestHeader) {
			continue
		}
		values, _ := raw.([]any)
		if found || len(values) != 1 || values[0] != expected {
			return false
		}
		found = true
	}
	return found
}

func openBaoCASZeroRequest(raw any) (string, string, bool) {
	body, _ := raw.(map[string]any)
	options, _ := body["options"].(map[string]any)
	values, _ := body["data"].(map[string]any)
	ca, _ := values["ca"].(string)
	dsn, _ := values["dsn"].(string)
	return ca, dsn, fields(body, "options", "data") && fields(options, "cas") && options["cas"] == json.Number("0") &&
		fields(values, "ca", "dsn") && auditHMAC(ca) && auditHMAC(dsn)
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

func (g *CNPGWriterGuard) matchesProbeAudit(probe CNPGWriterGuardProbe) bool {
	audit := jsonObject(probe.Audit)
	if audit["apiVersion"] != "audit.k8s.io/v1" || audit["kind"] != "Event" || audit["stage"] != "ResponseComplete" ||
		audit["level"] != "RequestResponse" || audit["verb"] != "create" || audit["auditID"] != probe.AuditID ||
		audit["requestURI"] != probe.RequestURI || audit["impersonatedUser"] != nil {
		return false
	}
	start, finish := auditTime(audit["requestReceivedTimestamp"]), auditTime(audit["stageTimestamp"])
	if start.IsZero() || finish.Before(start) || start.Before(probe.StartedAt.Add(-cnpgAuditClockSkew)) ||
		finish.After(probe.FinishedAt.Add(cnpgAuditClockSkew)) {
		return false
	}
	actor, _ := audit["user"].(map[string]any)
	ref, _ := audit["objectRef"].(map[string]any)
	if actor["username"] != g.cfg.Writer.Username || actor["uid"] != g.cfg.Writer.UID ||
		ref["namespace"] != probe.Target.Namespace || ref["name"] != probe.Target.Name || ref["resource"] != probe.Target.Resource ||
		ref["apiGroup"] != cnpgGroup || ref["apiVersion"] != cnpgVersion || !emptyString(ref["subresource"]) || !emptyString(ref["uid"]) {
		return false
	}
	if !containsCNPGQualificationDraft(jsonObject(probe.Request), audit["requestObject"]) {
		return false
	}
	annotations, _ := audit["annotations"].(map[string]any)
	for key, value := range annotations {
		if _, ok := value.(string); !ok || strings.HasPrefix(key, "failed-open.validating.webhook.admission.k8s.io/") ||
			strings.HasSuffix(key, "/"+AuditAnnotationKey) || strings.Contains(key, "/"+AuditAnnotationKeyForRequest("")) {
			return false
		}
	}
	response := jsonObject(probe.Response)
	status, _ := audit["responseStatus"].(map[string]any)
	return g.matchesProbeResponse(response) &&
		g.matchesDenial(status) && reflect.DeepEqual(response, audit["responseObject"])
}

func (g *CNPGWriterGuard) matchesProbeResponse(status map[string]any) bool {
	return status["apiVersion"] == "v1" && status["kind"] == "Status" && g.matchesDenial(status)
}

func (g *CNPGWriterGuard) matchesDenial(status map[string]any) bool {
	prefix := fmt.Sprintf("admission webhook %q denied the request: ", g.cfg.WebhookName)
	return status["code"] == json.Number("403") && status["status"] == "Failure" && status["reason"] == "Forbidden" &&
		(status["message"] == prefix+"CNPG CREATE was not authorized" || status["message"] == prefix+"CNPG CREATE differs from approved plan")
}

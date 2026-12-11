// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const cnpgAuditClockSkew = 3 * time.Second

type auditedCNPGCreate struct {
	id, objectUID, specDigest string
	completedAt               time.Time
}

func correlateCNPGCreateAudit(raw []byte, query CNPGCreateAuditQuery, dispatch dborderowner.EffectDispatch, annotation string,
	now time.Time,
) (auditedCNPGCreate, bool) {
	var audit auditedCNPGCreate
	event := jsonObject(raw)
	audit.id, _ = event["auditID"].(string)
	uri, _ := event["requestURI"].(string)
	if event["apiVersion"] != "audit.k8s.io/v1" || event["kind"] != "Event" || event["stage"] != "ResponseComplete" ||
		event["level"] != "RequestResponse" || event["verb"] != "create" || event["impersonatedUser"] != nil ||
		!jwsv1.ValidJTI(audit.id) || audit.id == query.AdmissionUID || !cnpgCreateAuditURI(uri, query.Target) {
		return audit, false
	}
	receivedAt := auditTime(event["requestReceivedTimestamp"])
	audit.completedAt = auditTime(event["stageTimestamp"])
	if receivedAt.IsZero() || audit.completedAt.Before(receivedAt) || audit.completedAt.After(now.Add(cnpgAuditClockSkew)) ||
		receivedAt.After(dispatch.ConsumedAt.Add(cnpgAuditClockSkew)) || audit.completedAt.Before(dispatch.ConsumedAt.Add(-cnpgAuditClockSkew)) {
		return audit, false
	}
	intent := dispatch.Permit.Intent
	actor, _ := event["user"].(map[string]any)
	ref, _ := event["objectRef"].(map[string]any)
	status, _ := event["responseStatus"].(map[string]any)
	if actor["username"] != intent.Principal || actor["uid"] != intent.PrincipalUID || status["code"] != json.Number("201") ||
		(!emptyString(status["status"]) && status["status"] != "Success") ||
		ref["namespace"] != query.Target.Namespace || ref["name"] != query.Target.Name || ref["resource"] != query.Target.Resource ||
		ref["apiGroup"] != cnpgGroup || ref["apiVersion"] != cnpgVersion || !emptyString(ref["subresource"]) {
		return audit, false
	}
	annotations, _ := event["annotations"].(map[string]any)
	prefix := query.WebhookName + "/"
	scoped := prefix + AuditAnnotationKeyForRequest(query.AdmissionUID)
	if annotations[prefix+AuditAnnotationKey] != annotation || annotations[scoped] != annotation {
		return audit, false
	}
	for key, value := range annotations {
		if _, isString := value.(string); !isString ||
			(strings.HasPrefix(key, prefix+AuditAnnotationKeyForRequest("")) && key != scoped) {
			return audit, false
		}
	}
	responseObject, _ := event["responseObject"].(map[string]any)
	uid, spec, ok := nativeCNPGObject(responseObject, query.Target)
	if !ok || (!emptyString(ref["uid"]) && ref["uid"] != uid) {
		return audit, false
	}
	audit.objectUID = uid
	audit.specDigest = objectSpecDigest(spec)
	createdBody, ok := bodyDigest(query.Target, responseObject)
	return audit, ok && createdBody == intent.PlanDigest
}

func cnpgCreateAuditURI(raw string, target CreateTarget) bool {
	uri, err := url.ParseRequestURI(raw)
	if err != nil || uri.IsAbs() || uri.Host != "" || uri.Fragment != "" ||
		uri.EscapedPath() != "/apis/"+cnpgGroup+"/"+cnpgVersion+"/namespaces/"+target.Namespace+"/"+target.Resource {
		return false
	}
	parameters, err := url.ParseQuery(uri.RawQuery)
	if err != nil {
		return false
	}
	for name := range parameters {
		if strings.EqualFold(name, "dryRun") {
			return false
		}
	}
	return true
}

func auditTime(value any) time.Time {
	text, _ := value.(string)
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// nativeCNPGObject selects the immutable spec for comparison. Controller-owned
// status and metadata may evolve after the exact CREATE has been corroborated.
func nativeCNPGObject(object map[string]any, target CreateTarget) (string, map[string]any, bool) {
	meta, _ := object["metadata"].(map[string]any)
	spec, _ := object["spec"].(map[string]any)
	uid, _ := meta["uid"].(string)
	version, _ := meta["resourceVersion"].(string)
	ok := object["apiVersion"] == cnpgGroup+"/"+cnpgVersion && object["kind"] == target.Kind &&
		meta["namespace"] == target.Namespace && meta["name"] == target.Name && jwsv1.ValidJTI(uid) &&
		jwsv1.ValidID(version) && meta["deletionTimestamp"] == nil && meta["deletionGracePeriodSeconds"] == nil && len(spec) != 0
	return uid, spec, ok
}

func objectSpecDigest(spec map[string]any) string {
	raw, _ := json.Marshal(spec)
	defer clear(raw)
	return domainDigest("iori/database/kubernetes/observed-create-spec/v1", raw)
}

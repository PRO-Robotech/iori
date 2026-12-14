// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func (v cnpgQualificationVerifier) validCapture(object CNPGCreateObject, request CNPGQualificationRequest,
	signed SignedCNPGQualificationCapture, now time.Time,
) bool {
	capture := signed.Capture
	if len(signed.Signature) != ed25519.SignatureSize {
		return false
	}
	message, err := CNPGQualificationCaptureMessage(capture)
	return err == nil && ed25519.Verify(v.captureKey, message, signed.Signature) &&
		validCNPGQualificationCapture(object, request, capture, now)
}

func validCNPGQualificationCapture(object CNPGCreateObject, request CNPGQualificationRequest,
	capture CNPGQualificationCapture, now time.Time,
) bool {
	if capture.Request != request || !jwsv1.ValidJTI(request.Nonce) || !jwsv1.ValidJTI(capture.AuditID) ||
		capture.AuditID == request.Nonce || capture.Status != http.StatusCreated ||
		capture.StartedAt.IsZero() || capture.FinishedAt.Before(capture.StartedAt) ||
		capture.FinishedAt.After(now.Add(cnpgAuditClockSkew)) {
		return false
	}
	event := jsonObject(capture.Audit)
	uri := request.RequestURI()
	if event["apiVersion"] != "audit.k8s.io/v1" || event["kind"] != "Event" || event["auditID"] != capture.AuditID ||
		event["stage"] != "ResponseComplete" || event["level"] != "RequestResponse" || event["verb"] != "create" ||
		uri == "" || event["requestURI"] != uri || event["impersonatedUser"] != nil {
		return false
	}
	started, finished := auditTime(event["requestReceivedTimestamp"]), auditTime(event["stageTimestamp"])
	if started.IsZero() || finished.Before(started) || started.Before(capture.StartedAt.Add(-cnpgAuditClockSkew)) ||
		finished.After(capture.FinishedAt.Add(cnpgAuditClockSkew)) {
		return false
	}
	auditUser, _ := event["user"].(map[string]any)
	ref, _ := event["objectRef"].(map[string]any)
	status, _ := event["responseStatus"].(map[string]any)
	target := request.Target
	if auditUser["username"] != request.Actor.Username || auditUser["uid"] != request.Actor.UID ||
		ref["namespace"] != target.Namespace || ref["name"] != target.Name || ref["resource"] != target.Resource ||
		ref["apiGroup"] != cnpgGroup || ref["apiVersion"] != cnpgVersion || !emptyString(ref["subresource"]) ||
		status["code"] != json.Number("201") || (!emptyString(status["status"]) && status["status"] != "Success") {
		return false
	}
	annotations, isObject := event["annotations"].(map[string]any)
	if !isObject || annotations[cnpgQualificationGuardMarker(target.NamespaceUID, request.Actor.UID)] != request.Actor.UID {
		return false
	}
	for key, value := range annotations {
		if _, isString := value.(string); !isString || strings.HasSuffix(key, "/"+AuditAnnotationKey) ||
			strings.Contains(key, "/"+AuditAnnotationKeyForRequest("")) {
			return false
		}
	}
	if !containsCNPGQualificationDraft(jsonObject(object.Object), event["requestObject"]) {
		return false
	}
	auditResponse, _ := event["responseObject"].(map[string]any)
	auditMeta, _ := auditResponse["metadata"].(map[string]any)
	auditUID, _ := auditMeta["uid"].(string)
	auditVersion, _ := auditMeta["resourceVersion"].(string)
	if !jwsv1.ValidJTI(auditUID) || (!emptyString(ref["uid"]) && ref["uid"] != auditUID) ||
		(!emptyString(ref["resourceVersion"]) && ref["resourceVersion"] != auditVersion) ||
		!reflect.DeepEqual(auditResponse, jsonObject(capture.Response)) {
		return false
	}
	_, _, err := approvedCNPGOrderBody(object, capture.Response)
	return err == nil
}

// Keep the policy identity aligned with deploy/database-qualification/render.py.
func cnpgQualificationGuardMarker(namespaceUID, actorUID string) string {
	sum := sha256.Sum256([]byte(namespaceUID + "/" + actorUID))
	return "iori-cnpg-qualify-" + hex.EncodeToString(sum[:12]) + "/dry-run-qualified-v1"
}

// Kubernetes decodes CRD schema defaults before logging requestObject, but
// before processing the mutating admission chain. The collector signs the
// actual outbound bytes separately; here the audit object must preserve every
// draft field while it may include schema defaults.
func containsCNPGQualificationDraft(expected, observed any) bool {
	switch want := expected.(type) {
	case map[string]any:
		got, ok := observed.(map[string]any)
		if !ok {
			return false
		}
		for key, wantPart := range want {
			if !containsCNPGQualificationDraft(wantPart, got[key]) {
				return false
			}
		}
		return true
	case []any:
		got, ok := observed.([]any)
		if !ok || len(want) != len(got) {
			return false
		}
		for index, wantPart := range want {
			if !containsCNPGQualificationDraft(wantPart, got[index]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(want, observed)
	}
}

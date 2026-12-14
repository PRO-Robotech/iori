// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const cnpgGroup = "postgresql.cnpg.io"
const cnpgVersion = "v1"
const cnpgCreateFieldManagerPrefix = "iori-db-create-v1-"

func decodeReview(raw []byte) (string, map[string]any, bool) {
	root := jsonObject(raw)
	request, _ := root["request"].(map[string]any)
	uid, _ := request["uid"].(string)
	ok := len(root) == 3 && root["apiVersion"] == reviewVersion && root["kind"] == "AdmissionReview" && jwsv1.ValidJTI(uid)
	return uid, request, ok
}

func nativeCreate(enrolled NamespaceTarget, request map[string]any) (CreateTarget, WriterIdentity, bool, string, map[string]any, bool) {
	target := CreateTarget{NamespaceTarget: enrolled}
	if !fields(request, "uid", "kind", "resource", "operation", "namespace", "name", "userInfo", "object", "oldObject",
		"dryRun", "options", "requestKind", "requestResource", "requestSubResource", "subResource") ||
		request["operation"] != "CREATE" || request["namespace"] != enrolled.Namespace || request["oldObject"] != nil ||
		!emptyString(request["subResource"]) || !emptyString(request["requestSubResource"]) {
		return target, WriterIdentity{}, false, "", nil, false
	}
	target.Name, _ = request["name"].(string)
	kind, _ := request["kind"].(map[string]any)
	target.Kind, _ = kind["kind"].(string)
	target.Resource = cnpgResource(target.Kind)
	if !objectName(target.Name) || target.Resource == "" || !resourceIdentity(request["kind"], "kind", target.Kind) ||
		!resourceIdentity(request["resource"], "resource", target.Resource) {
		return target, WriterIdentity{}, false, "", nil, false
	}
	if converted, supplied := request["requestKind"]; supplied && !resourceIdentity(converted, "kind", target.Kind) {
		return target, WriterIdentity{}, false, "", nil, false
	}
	if converted, supplied := request["requestResource"]; supplied && !resourceIdentity(converted, "resource", target.Resource) {
		return target, WriterIdentity{}, false, "", nil, false
	}
	user, _ := request["userInfo"].(map[string]any)
	var writer WriterIdentity
	writer.Username, _ = user["username"].(string)
	writer.UID, _ = user["uid"].(string)
	dryRun, dryRunSet := request["dryRun"].(bool)
	object, _ := request["object"].(map[string]any)
	attemptID, optionsOK := createOptionsAttempt(request["options"], dryRun)
	ok := fields(user, "username", "uid", "groups", "extra") && validUserSupplement(user) && principal.MatchString(writer.Username) &&
		jwsv1.ValidJTI(writer.UID) && dryRunSet && optionsOK && object != nil
	return target, writer, dryRun, attemptID, object, ok
}

func validUserSupplement(user map[string]any) bool {
	if groups, supplied := user["groups"]; supplied && !stringArray(groups) {
		return false
	}
	if extra, supplied := user["extra"]; supplied {
		entries, ok := extra.(map[string]any)
		if !ok {
			return false
		}
		for _, values := range entries {
			if !stringArray(values) {
				return false
			}
		}
	}
	return true
}

func stringArray(value any) bool {
	array, ok := value.([]any)
	if !ok {
		return false
	}
	for _, value := range array {
		if _, ok := value.(string); !ok {
			return false
		}
	}
	return true
}

func createOptionsAttempt(value any, dryRun bool) (string, bool) {
	options, ok := value.(map[string]any)
	if !ok || !fields(options, "apiVersion", "kind", "dryRun", "fieldManager", "fieldValidation") ||
		(options["kind"] != nil && options["kind"] != "CreateOptions") ||
		(options["apiVersion"] != nil && options["apiVersion"] != "v1" && options["apiVersion"] != "meta.k8s.io/v1") {
		return "", false
	}
	for _, field := range []string{"fieldManager", "fieldValidation"} {
		if value, supplied := options[field]; supplied {
			if _, ok := value.(string); !ok {
				return "", false
			}
		}
	}
	dryOption, supplied := options["dryRun"]
	actions, dryOptionOK := dryOption.([]any)
	if dryRun {
		return "", dryOptionOK && len(actions) == 1 && actions[0] == "All"
	}
	if (supplied && (!dryOptionOK || len(actions) != 0)) || options["fieldValidation"] != "Strict" {
		return "", false
	}
	manager, _ := options["fieldManager"].(string)
	attemptID, prefixed := strings.CutPrefix(manager, cnpgCreateFieldManagerPrefix)
	return attemptID, prefixed && jwsv1.ValidJTI(attemptID)
}

func cnpgCreateQuery(attemptID string) string {
	return "fieldManager=" + cnpgCreateFieldManagerPrefix + attemptID + "&fieldValidation=Strict"
}

func resourceIdentity(value any, key, expected string) bool {
	obj, _ := value.(map[string]any)
	return len(obj) == 3 && obj["group"] == cnpgGroup && obj["version"] == cnpgVersion && obj[key] == expected
}

func objectName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func cnpgResource(kind string) string {
	switch kind {
	case "Cluster":
		return "clusters"
	case "Database":
		return "databases"
	case "DatabaseRole":
		return "databaseroles"
	default:
		return ""
	}
}

func allowsOperation(kind string, operation dborderowner.EffectOperation) bool {
	switch kind {
	case "Cluster":
		return operation == dborderowner.CreateCluster
	case "Database":
		return operation == dborderowner.CreateDatabase
	case "DatabaseRole":
		return operation == dborderowner.CreateMigrationRole || operation == dborderowner.CreateRuntimeRole
	default:
		return false
	}
}

// TargetDigest uses exact native coordinates and the accepted logical operation.
// The fixed CNPG group, version and CREATE verb are part of the v1 fingerprint.
func TargetDigest(target CreateTarget, operation dborderowner.EffectOperation) string {
	a := target.Scope.Address
	parts := []string{target.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID,
		target.ClusterID, target.Namespace, target.NamespaceUID, cnpgGroup, cnpgVersion, target.Kind,
		target.Resource, "CREATE", target.Name, string(operation)}
	raw, _ := json.Marshal(parts)
	return domainDigest("iori/database/kubernetes/create-target/v1", raw)
}

// CreateBodyDigest is shared with the installed plan source. It hashes the
// full post-default operation shape except server bookkeeping metadata. JSON
// object keys sort, array order and exact numeric tokens are retained.
func CreateBodyDigest(target CreateTarget, raw []byte) (string, error) {
	digest, ok := bodyDigest(target, jsonObject(raw))
	if !ok {
		return "", dborderowner.ErrInvalid
	}
	return digest, nil
}

func bodyDigest(target CreateTarget, object map[string]any) (string, bool) {
	meta, _ := object["metadata"].(map[string]any)
	spec, _ := object["spec"].(map[string]any)
	if !fields(object, "apiVersion", "kind", "metadata", "spec", "status") ||
		object["apiVersion"] != cnpgGroup+"/"+cnpgVersion || object["kind"] != target.Kind || target.Resource == "" || cnpgResource(target.Kind) != target.Resource ||
		!objectName(target.Name) || meta["namespace"] != target.Namespace || meta["name"] != target.Name ||
		!emptyString(meta["generateName"]) || meta["deletionTimestamp"] != nil || meta["deletionGracePeriodSeconds"] != nil || len(spec) == 0 {
		return "", false
	}
	if uid, present := meta["uid"]; present && uid != nil {
		text, ok := uid.(string)
		if !ok || !jwsv1.ValidJTI(text) {
			return "", false
		}
	}
	if status := object["status"]; status != nil {
		state, ok := status.(map[string]any)
		if !ok || len(state) != 0 {
			return "", false
		}
	}
	for _, name := range []string{"uid", "resourceVersion", "managedFields", "creationTimestamp", "generation"} {
		delete(meta, name)
	}
	delete(object, "status")
	canonical, err := json.Marshal(object)
	if err != nil {
		return "", false
	}
	defer clear(canonical)
	return domainDigest("iori/database/kubernetes/create-body/v1", canonical), true
}

// AuditAnnotationKeyForRequest identifies the native AdmissionReview UID. It
// is not the auditID assigned independently by kube-apiserver.
func AuditAnnotationKeyForRequest(uid string) string {
	return "iori-db-create-uid-" + uid
}

// ConsumptionAuditValue recomputes the value from the exact native claim and
// WAL-confirmed dispatch even after permit expiry. It is evidence of webhook
// admission. The observer still verifies the completed native audit and UID.
func ConsumptionAuditValue(claim CreateClaim, dispatch dborderowner.EffectDispatch) (string, error) {
	intent := claim.Request.Intent
	if dispatch.Permit.Intent != intent || dispatch.RequestID != claim.Request.RequestID || dispatch.Permit.RequestID != dispatch.RequestID ||
		!jwsv1.ValidJTI(dispatch.RequestID) || !jwsv1.ValidJTI(dispatch.Permit.ID) || !jwsv1.ValidJTI(claim.Request.CNPGAttemptID) ||
		dispatch.Permit.CNPGAttemptID != claim.Request.CNPGAttemptID ||
		!workloaddelivery.ValidMaterialDigest(intent.ProviderPlanDigest) ||
		!workloaddelivery.ValidMaterialDigest(dispatch.ProofDigest) || !workloaddelivery.ValidMaterialDigest(intent.PlanDigest) ||
		!jwsv1.ValidJTI(intent.PrincipalUID) || !principal.MatchString(intent.Principal) ||
		intent.Order.Key.Scope != claim.Target.Scope || !allowsOperation(claim.Target.Kind, intent.Operation) ||
		intent.TargetDigest != TargetDigest(claim.Target, intent.Operation) ||
		dispatch.ConsumedAt.IsZero() || !dispatch.ConsumedAt.Before(dispatch.Permit.ExpiresAt) {
		return "", dborderowner.ErrInvalid
	}
	raw, _ := json.Marshal([]string{claim.Request.CNPGAttemptID, dispatch.RequestID, dispatch.Permit.ID, dispatch.ProofDigest, intent.ProviderPlanDigest,
		intent.Order.Key.RequestID, intent.Order.AttemptID, intent.Order.DecisionID, intent.TargetDigest, intent.PlanDigest,
		intent.Principal, intent.PrincipalUID, dispatch.ConsumedAt.UTC().Format(time.RFC3339Nano),
		dispatch.Permit.ExpiresAt.UTC().Format(time.RFC3339Nano)})
	return domainDigest("iori/database/kubernetes/create-consumption/v1", raw), nil
}

func domainDigest(domain string, raw []byte) string {
	hash := sha256.New()
	_, _ = io.WriteString(hash, domain+"\x00")
	_, _ = hash.Write(raw)
	return fmt.Sprintf("sha256:%x", hash.Sum(nil))
}

func fields(object map[string]any, allowed ...string) bool {
	if object == nil {
		return false
	}
	for name := range object {
		if !slices.Contains(allowed, name) {
			return false
		}
	}
	return true
}

func emptyString(value any) bool { return value == nil || value == "" }

func jsonObject(raw []byte) map[string]any {
	if len(raw) > maxReviewSize || !utf8.Valid(raw) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, ok := readValue(decoder, 1)
	if _, err := decoder.Token(); !ok || err != io.EOF {
		return nil
	}
	object, _ := value.(map[string]any)
	return object
}

// The same lossless, duplicate-rejecting token pattern as podshape. A closed
// AdmissionReview header uses exact field names without Go's typed case folding.
func readValue(decoder *json.Decoder, depth int) (any, bool) {
	if depth > 32 {
		return nil, false
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, false
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for decoder.More() {
			raw, err := decoder.Token()
			key, ok := raw.(string)
			if err != nil || !ok {
				return nil, false
			}
			if _, found := object[key]; found {
				return nil, false
			}
			value, ok := readValue(decoder, depth+1)
			if !ok {
				return nil, false
			}
			object[key] = value
		}
		end, err := decoder.Token()
		return object, err == nil && end == json.Delim('}')
	case json.Delim('['):
		array := []any{}
		for decoder.More() {
			value, ok := readValue(decoder, depth+1)
			if !ok {
				return nil, false
			}
			array = append(array, value)
		}
		end, err := decoder.Token()
		return array, err == nil && end == json.Delim(']')
	default:
		_, delimiter := token.(json.Delim)
		return token, !delimiter
	}
}

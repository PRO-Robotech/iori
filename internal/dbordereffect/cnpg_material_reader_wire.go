// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func decodeCNPGMaterialObject(object map[string]any, version, kind, namespace string, item CNPGMaterialItem) (CNPGMaterialObject, bool) {
	var result CNPGMaterialObject
	metadata, _ := object["metadata"].(map[string]any)
	uid, _ := metadata["uid"].(string)
	rv, _ := metadata["resourceVersion"].(string)
	actualNamespace, namespaceOK := materialOptionalString(metadata["namespace"])
	generation, generationOK := materialGeneration(metadata["generation"])
	if object["apiVersion"] != version || object["kind"] != kind || metadata["name"] != item.Name ||
		!namespaceOK || actualNamespace != namespace || !jwsv1.ValidJTI(uid) || (item.UID != "" && uid != item.UID) ||
		!validMaterialRV(rv) || !generationOK || metadata["deletionTimestamp"] != nil || metadata["deletionGracePeriodSeconds"] != nil {
		return result, false
	}
	return CNPGMaterialObject{
		Revision:  CNPGMaterialRevision{Item: CNPGMaterialItem{Name: item.Name, UID: uid}, ResourceVersion: rv},
		Namespace: namespace, Generation: generation,
	}, true
}

func decodeCNPGMaterialCluster(object CNPGMaterialObject, raw map[string]any, q CNPGMaterialQuery) (CNPGMaterialCluster, bool) {
	status, _ := raw["status"].(map[string]any)
	ready := trueCNPGMaterialCondition(status["conditions"], "Ready", "ClusterIsReady")
	readyGeneration, _ := materialGeneration(ready["observedGeneration"])
	primary, _ := status["currentPrimary"].(string)
	if readyGeneration != object.Generation || status["phase"] != "Cluster in healthy state" || !dnsLabel.MatchString(primary) {
		return CNPGMaterialCluster{}, false
	}
	spec, specOK := raw["spec"].(map[string]any)
	specCert, specCertOK := spec["certificates"].(map[string]any)
	currentCert, _ := status["certificates"].(map[string]any)
	specCA, specCAOK := materialOptionalString(specCert["serverCASecret"])
	specTLS, specTLSOK := materialOptionalString(specCert["serverTLSSecret"])
	currentCA, _ := currentCert["serverCASecret"].(string)
	currentTLS, _ := currentCert["serverTLSSecret"].(string)
	if !specOK || (!specCertOK && spec["certificates"] != nil) || !specCAOK || !specTLSOK || currentCA != q.CASecret {
		return CNPGMaterialCluster{}, false
	}
	generated := q.TLSSecret == (CNPGMaterialItem{})
	if generated && (specCA != "" || specTLS != "" || currentTLS != q.Cluster.Name+"-server") ||
		!generated && (specCA != q.CASecret || specTLS != q.TLSSecret.Name || currentTLS != q.TLSSecret.Name) {
		return CNPGMaterialCluster{}, false
	}
	return CNPGMaterialCluster{
		CNPGMaterialObject: object, Ready: true, ReadyGeneration: readyGeneration, Primary: primary,
		SpecServerCASecret: specCA, SpecServerTLSSecret: specTLS, ServerCASecret: currentCA, ServerTLSSecret: currentTLS,
		OperatorGeneratedServerCA: generated,
	}, true
}

func decodeCNPGMaterialDatabase(object CNPGMaterialObject, raw map[string]any, clusterName string) (CNPGMaterialDatabase, bool) {
	spec, _ := raw["spec"].(map[string]any)
	status, _ := raw["status"].(map[string]any)
	cluster, _ := spec["cluster"].(map[string]any)
	name, _ := spec["name"].(string)
	owner, _ := spec["owner"].(string)
	generation, _ := materialGeneration(status["observedGeneration"])
	if cluster["name"] != clusterName || spec["ensure"] != "present" || !cnpgSQLName.MatchString(name) || !cnpgSQLName.MatchString(owner) ||
		status["applied"] != true || generation != object.Generation {
		return CNPGMaterialDatabase{}, false
	}
	return CNPGMaterialDatabase{
		CNPGMaterialObject: object, ClusterName: clusterName, Name: name, Owner: owner, Applied: true, ObservedGeneration: generation,
	}, true
}

func decodeCNPGMaterialRole(object CNPGMaterialObject, raw map[string]any, q CNPGMaterialQuery) (CNPGMaterialRole, bool) {
	spec, _ := raw["spec"].(map[string]any)
	status, _ := raw["status"].(map[string]any)
	cluster, _ := spec["cluster"].(map[string]any)
	password, _ := spec["password"].(map[string]any)
	passwordState, _ := status["password"].(map[string]any)
	passwordName, passwordNameOK := materialOptionalString(password["secret"])
	role, _ := spec["name"].(string)
	generation, _ := materialGeneration(status["observedGeneration"])
	if cluster["name"] != q.Cluster.Name || !cnpgSQLName.MatchString(role) || spec["ensure"] != "present" || spec["login"] != true ||
		!unprivilegedCNPGMaterialRole(spec) || spec["passwordSecret"] != nil || password["mode"] != "generate" ||
		!passwordNameOK || (passwordName != "" && passwordName != q.PasswordSecret) || passwordState["secretName"] != q.PasswordSecret ||
		(passwordState["pendingRevocation"] != nil && passwordState["pendingRevocation"] != false) ||
		status["clientCertificate"] != nil || status["applied"] != true || generation != object.Generation {
		return CNPGMaterialRole{}, false
	}

	// In CNPG 1.31.0 the operator condition records the observed Secret
	// revision but has no ObservedGeneration. The instance manager records
	// the applied revision and current role generation separately.
	secretChange := trueCNPGMaterialCondition(status["conditions"], "PasswordSecretChange", "ChangeDetected")
	version, _ := secretChange["message"].(string)
	expiry, expiryOK := cnpgMaterialPasswordExpiry(spec, password, passwordState)
	if !validMaterialRV(version) || status["secretResourceVersion"] != version || !expiryOK {
		return CNPGMaterialRole{}, false
	}
	return CNPGMaterialRole{
		CNPGMaterialObject: object, ClusterName: q.Cluster.Name, Name: role, Login: true, Applied: true, Generated: true,
		ObservedGeneration: generation, PasswordSecret: q.PasswordSecret, PasswordVersion: version, PasswordExpiry: expiry,
	}, true
}

func unprivilegedCNPGMaterialRole(spec map[string]any) bool {
	for _, field := range []string{"superuser", "createdb", "createrole", "replication", "bypassrls", "disablePassword"} {
		if spec[field] != nil && spec[field] != false {
			return false
		}
	}
	// CNPG defaults an existing certificate block to enabled. The admitted
	// runtime role uses a generated password and may not issue a client key.
	if certificate := spec["clientCertificate"]; certificate != nil {
		settings, ok := certificate.(map[string]any)
		if !ok || settings["enabled"] != false {
			return false
		}
	}
	roles, rolesOK := spec["inRoles"].([]any)
	return spec["inRoles"] == nil || (rolesOK && len(roles) == 0)
}

func cnpgMaterialPasswordExpiry(spec, password, state map[string]any) (time.Time, bool) {
	expiration, expirationOK := materialOptionalString(state["expiration"])
	applied, appliedOK := materialOptionalString(state["appliedExpiration"])
	validUntil, validUntilOK := materialOptionalString(spec["validUntil"])
	duration, durationOK := materialOptionalString(password["duration"])
	if !expirationOK || !appliedOK || !validUntilOK || !durationOK || expiration != applied ||
		(duration != "" && (expiration == "" || validUntil != "")) || (duration == "" && expiration != "") {
		return time.Time{}, false
	}
	if duration == "" {
		expiration = validUntil
	}
	if expiration == "" {
		return time.Time{}, true
	}
	expiry, err := time.Parse(time.RFC3339, expiration)
	return expiry.UTC(), err == nil && !expiry.IsZero()
}

func trueCNPGMaterialCondition(value any, kind, reason string) map[string]any {
	conditions, _ := value.([]any)
	var result map[string]any
	for _, item := range conditions {
		condition, ok := item.(map[string]any)
		if !ok {
			return nil
		}
		if condition["type"] != kind {
			continue
		}
		if result != nil || condition["status"] != "True" || condition["reason"] != reason {
			return nil
		}
		result = condition
	}
	return result
}

func materialOptionalString(value any) (string, bool) {
	if value == nil {
		return "", true
	}
	text, ok := value.(string)
	return text, ok
}

func materialGeneration(value any) (int64, bool) {
	if value == nil {
		return 0, true
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	generation, err := number.Int64()
	return generation, err == nil && generation >= 0
}

type cnpgMaterialSecretPurpose int

const (
	cnpgMaterialPassword cnpgMaterialSecretPurpose = iota
	cnpgMaterialCA
	cnpgMaterialTLS
)

func (r *CNPGMaterialReader) readSecret(ctx context.Context, token string, purpose cnpgMaterialSecretPurpose, expected CNPGMaterialRevision) (CNPGMaterialSecret, map[string]any, error) {
	var empty CNPGMaterialSecret
	q := r.cfg.Target
	namespace := q.Namespace.Namespace
	path := "/api/v1/namespaces/" + namespace + "/secrets/" + expected.Item.Name
	// PartialObjectMetadata omits the native Secret type. The full response
	// stays in the reader even for the metadata-only authority observation.
	object := r.kube.object(ctx, token, http.MethodGet, path, nil, http.StatusOK)
	snapshot, ok := decodeCNPGMaterialObject(object, "v1", "Secret", namespace, expected.Item)
	if !ok || (expected.ResourceVersion != "" && snapshot.Revision.ResourceVersion != expected.ResourceVersion) {
		return empty, nil, ErrUnresolvedCNPGMaterial
	}
	typ, _ := object["type"].(string)
	metadata, _ := object["metadata"].(map[string]any)
	result := CNPGMaterialSecret{Revision: snapshot.Revision, Namespace: snapshot.Namespace, Type: typ}
	if !decodeCNPGMaterialController(&result, metadata["ownerReferences"]) {
		return empty, nil, ErrUnresolvedCNPGMaterial
	}
	switch purpose {
	case cnpgMaterialPassword:
		ok = result.matches(namespace, q.PasswordSecret, "kubernetes.io/basic-auth", "DatabaseRole", q.RuntimeRole)
	case cnpgMaterialCA:
		if q.TLSSecret == (CNPGMaterialItem{}) {
			ok = result.matches(namespace, q.CASecret, "Opaque", "Cluster", q.Cluster)
		} else {
			ok = result.matchesNativeSecret(namespace, CNPGMaterialItem{Name: q.CASecret, UID: q.CASecretUID}, "Opaque")
		}
	case cnpgMaterialTLS:
		ok = result.matchesNativeSecret(namespace, q.TLSSecret, "kubernetes.io/tls")
	default:
		ok = false
	}
	if !ok {
		return empty, nil, ErrUnresolvedCNPGMaterial
	}
	data, _ := object["data"].(map[string]any)
	return result, data, nil
}

func decodeCNPGMaterialController(result *CNPGMaterialSecret, value any) bool {
	if value == nil {
		return true
	}
	references, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range references {
		ref, ok := item.(map[string]any)
		if !ok {
			return false
		}
		switch ref["controller"] {
		case nil, false:
			continue
		case true:
			name, _ := ref["name"].(string)
			uid, _ := ref["uid"].(string)
			version, _ := ref["apiVersion"].(string)
			kind, _ := ref["kind"].(string)
			if result.Controller != (CNPGMaterialItem{}) || !objectName(name) || !jwsv1.ValidJTI(uid) || version == "" || kind == "" {
				return false
			}
			result.Controller = CNPGMaterialItem{Name: name, UID: uid}
			result.ControllerAPIVersion, result.ControllerKind = version, kind
		default:
			return false
		}
	}
	return true
}

func decodeCNPGSecretValue(data map[string]any, field string, maxSize int) []byte {
	encoded, _ := data[field].(string)
	if len(encoded) == 0 || len(encoded) > base64.StdEncoding.EncodedLen(maxSize) || strings.ContainsAny(encoded, "\r\n") {
		return nil
	}
	value, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(value) > maxSize {
		clear(value)
		return nil
	}
	return value
}

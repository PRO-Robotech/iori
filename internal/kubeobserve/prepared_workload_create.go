// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const preparedWorkloadCreateLifetime = 30 * time.Second

// PreparedWorkloadCreateKey identifies one CREATE attempt. Namespace is empty
// for a Namespace CREATE, even when the AdmissionReview carries its name there.
type PreparedWorkloadCreateKey struct {
	ClusterID string `json:"clusterId"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Marker    string `json:"marker"`
}

func (k PreparedWorkloadCreateKey) Valid() bool {
	if !jwsv1.ValidID(k.ClusterID) || !validWorkloadMarker(k.Marker, "sha256:") {
		return false
	}
	switch k.Kind {
	case "Namespace":
		return k.Namespace == "" && dnsLabel.MatchString(k.Name)
	case "ServiceAccount":
		return dnsLabel.MatchString(k.Namespace) && jwsv1.ValidApplicationID(k.Name)
	case "Deployment":
		return dnsLabel.MatchString(k.Namespace) && jwsv1.ValidEnvironmentID(k.Name)
	default:
		return false
	}
}

// PreparedWorkloadCreateScope is the installed ordinary owner and the exact
// pending declaration which authorized preparation of this native object.
type PreparedWorkloadCreateScope struct {
	InstallationID string             `json:"installationId"`
	ControllerID   string             `json:"controllerId"`
	Address        fenceproof.Address `json:"address"`
	TargetID       string             `json:"targetId"`
	ComponentID    string             `json:"componentId"`
	Generation     int64              `json:"assignmentGeneration"`
	Revision       int64              `json:"specRevision"`
	TargetsDigest  string             `json:"protectedTargetsDigest"`
	SpecDigest     string             `json:"specDigest"`
	PolicyDigest   string             `json:"policyDigest"`
}

func (s PreparedWorkloadCreateScope) valid() bool {
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(s.ControllerID) &&
		dnsLabel.MatchString(s.Address.AccountID) && jwsv1.ValidID(s.Address.ProjectID) &&
		jwsv1.ValidApplicationID(s.Address.ApplicationID) && jwsv1.ValidEnvironmentID(s.Address.EnvironmentID) &&
		jwsv1.ValidID(s.TargetID) && dnsLabel.MatchString(s.ComponentID) && s.Generation == 1 && s.Revision > 0 &&
		validWorkloadMarker(s.TargetsDigest, "sha256:") && validWorkloadMarker(s.SpecDigest, "sha256:") &&
		validWorkloadMarker(s.PolicyDigest, "sha256:")
}

// PreparedWorkloadCreateActor identifies the projected credential used by the
// sender. Admission must compare it with the authenticated Kubernetes user.
type PreparedWorkloadCreateActor struct {
	Username       string `json:"username"`
	UID            string `json:"uid"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
	PodName        string `json:"podName"`
	PodUID         string `json:"podUid"`
	CredentialID   string `json:"credentialId,omitempty"`
}

func (a PreparedWorkloadCreateActor) valid() bool {
	return dnsLabel.MatchString(a.Namespace) && dnsSubdomain(a.ServiceAccount) &&
		a.Username == "system:serviceaccount:"+a.Namespace+":"+a.ServiceAccount && jwsv1.ValidID(a.UID) &&
		dnsSubdomain(a.PodName) && jwsv1.ValidJTI(a.PodUID) &&
		(a.CredentialID == "" || (strings.HasPrefix(a.CredentialID, "JTI=") && jwsv1.ValidJTI(strings.TrimPrefix(a.CredentialID, "JTI="))))
}

// PreparedWorkloadCreate is written before a one-shot CREATE. ObjectJSON is
// the complete originating native object before API-server defaults.
type PreparedWorkloadCreate struct {
	Key               PreparedWorkloadCreateKey   `json:"key"`
	Operation         string                      `json:"operation"`
	Scope             PreparedWorkloadCreateScope `json:"scope"`
	Actor             PreparedWorkloadCreateActor `json:"actor"`
	NamespaceUID      UID                         `json:"namespaceUid,omitempty"`
	ServiceAccountUID UID                         `json:"serviceAccountUid,omitempty"`
	ObjectJSON        string                      `json:"object"`
	ObjectDigest      string                      `json:"objectDigest"`
	AuditID           string                      `json:"auditId"`
	ExpiresUnix       int64                       `json:"expiresUnix"`
}

// Valid checks the identity, scope and self-consistency of the frozen request.
// It does not authorize a live operation.
func (r PreparedWorkloadCreate) Valid() bool {
	if !r.Key.Valid() || r.Operation != "CREATE" || !r.Scope.valid() || !r.Actor.valid() ||
		!jwsv1.ValidJTI(r.AuditID) || r.ExpiresUnix <= 0 {
		return false
	}
	address := r.Scope.Address
	switch r.Key.Kind {
	case "Namespace":
		if r.Key.Name != address.AccountID || r.NamespaceUID != "" || r.ServiceAccountUID != "" {
			return false
		}
	case "ServiceAccount":
		if r.Key.Namespace != address.AccountID || r.Key.Name != address.ApplicationID ||
			!jwsv1.ValidID(string(r.NamespaceUID)) || r.ServiceAccountUID != "" {
			return false
		}
	case "Deployment":
		if r.Key.Namespace != address.AccountID || r.Key.Name != address.EnvironmentID ||
			!jwsv1.ValidID(string(r.NamespaceUID)) || !jwsv1.ValidID(string(r.ServiceAccountUID)) {
			return false
		}
	}
	return r.validObject()
}

func (r PreparedWorkloadCreate) validObject() bool {
	if len(r.ObjectJSON) == 0 || len(r.ObjectJSON) > maxPageBytes || !utf8.ValidString(r.ObjectJSON) {
		return false
	}
	raw := []byte(r.ObjectJSON)
	canonical, err := jcs.Transform(raw)
	if err != nil || string(canonical) != r.ObjectJSON {
		return false
	}
	digest, err := nativecreate.Digest(raw)
	if err != nil || digest != r.ObjectDigest {
		return false
	}
	version, markerKey, namespaceUIDKey := "v1", WorkloadIdentityIntentAnnotation, WorkloadIdentityNamespaceUIDAnnotation
	if r.Key.Kind == "Deployment" {
		version, markerKey, namespaceUIDKey = "apps/v1", WorkloadSlotIntentAnnotation, WorkloadSlotNamespaceUIDAnnotation
	}
	var kind, apiVersion, name, namespace, generateName, marker string
	var namespaceUID, serviceAccountUID, objectUID UID
	var metadata, annotations json.RawMessage
	return readObject(raw, map[string]any{"apiVersion": &apiVersion, "kind": &kind, "metadata": &metadata}) == nil &&
		kind == r.Key.Kind && apiVersion == version &&
		readObject(metadata, map[string]any{"name": &name, "namespace": &namespace, "generateName": &generateName,
			"uid": &objectUID, "annotations": &annotations}) == nil && name == r.Key.Name && namespace == r.Key.Namespace &&
		generateName == "" && objectUID == "" &&
		readObject(annotations, map[string]any{markerKey: &marker, namespaceUIDKey: &namespaceUID,
			WorkloadSlotServiceAccountUIDAnnotation: &serviceAccountUID}) == nil &&
		marker == r.Key.Marker && namespaceUID == r.NamespaceUID && serviceAccountUID == r.ServiceAccountUID
}

// ReadyAt bounds admission to a current preparation. Expiry leaves the write
// outcome unresolved for native audit recovery.
func (r PreparedWorkloadCreate) ReadyAt(now time.Time) bool {
	return r.ExpiresUnix > now.Unix() && r.ExpiresUnix <= now.Add(preparedWorkloadCreateLifetime).Unix()
}

func prepareWorkloadCreate(ctx context.Context, key PreparedWorkloadCreateKey, target PreparedWorkloadCreateScope,
	namespaceUID, serviceAccountUID UID, auditID, credential string, body []byte,
) (PreparedWorkloadCreate, error) {
	if ctx.Err() != nil {
		return PreparedWorkloadCreate{}, unavailable(ctx)
	}
	actor, err := preparedWorkloadCreateActor(credential)
	if err != nil {
		return PreparedWorkloadCreate{}, err
	}
	canonical, err := jcs.Transform(body)
	if err != nil {
		return PreparedWorkloadCreate{}, ErrInvalidConfig
	}
	digest, err := nativecreate.Digest(canonical)
	if err != nil {
		return PreparedWorkloadCreate{}, ErrInvalidConfig
	}
	receipt := PreparedWorkloadCreate{
		Key: key, Operation: "CREATE", Scope: target, Actor: actor, NamespaceUID: namespaceUID, ServiceAccountUID: serviceAccountUID,
		ObjectJSON: string(canonical), ObjectDigest: digest, AuditID: auditID, ExpiresUnix: time.Now().Add(preparedWorkloadCreateLifetime).Unix(),
	}
	if !receipt.Valid() {
		return PreparedWorkloadCreate{}, ErrInvalidConfig
	}
	return receipt, nil
}

func preparedWorkloadCreateActor(credential string) (PreparedWorkloadCreateActor, error) {
	if !controllerAssertionJWT.MatchString(credential) {
		return PreparedWorkloadCreateActor{}, ErrInvalidConfig
	}
	_, payload, _ := strings.Cut(credential, ".")
	payload, _, _ = strings.Cut(payload, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	var actor PreparedWorkloadCreateActor
	var jti string
	var native, account, pod json.RawMessage
	if err != nil || !utf8.Valid(raw) ||
		readObject(raw, map[string]any{"sub": &actor.Username, "jti": &jti, "kubernetes.io": &native}) != nil ||
		readObject(native, map[string]any{"namespace": &actor.Namespace, "serviceaccount": &account, "pod": &pod}) != nil ||
		readObject(account, map[string]any{"name": &actor.ServiceAccount, "uid": &actor.UID}) != nil ||
		readObject(pod, map[string]any{"name": &actor.PodName, "uid": &actor.PodUID}) != nil {
		return PreparedWorkloadCreateActor{}, ErrInvalidConfig
	}
	if jti != "" {
		actor.CredentialID = "JTI=" + jti
	}
	if !actor.valid() {
		return PreparedWorkloadCreateActor{}, ErrInvalidConfig
	}
	return actor, nil
}

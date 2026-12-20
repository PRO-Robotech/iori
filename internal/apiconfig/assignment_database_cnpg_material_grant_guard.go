// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgMigrationMaterialGrantGuardSpecHash = "0562f5096e4340d6d2526836b6a285277fb612e5cec711d47016db6b129ce57a"
	cnpgMaterialGrantGuardName              = "iori-cnpg-material-grants"
	cnpgMaterialGrantGuardVersion           = "admissionregistration.k8s.io/v1"
	cnpgMaterialGrantGuardSpecHash          = "99b1e3767d6f24d394edad2ed0a235b0624f24b7fb6c3d2f77f0aeac9be3987e"
)

type cnpgMaterialGrantGuardObject struct {
	APIVersion, Kind string
	Metadata         struct {
		Name, Namespace, UID, ResourceVersion string
		Generation                            int64
		DeletionTimestamp                     *string
	}
	Spec   json.RawMessage
	Status struct {
		ObservedGeneration int64
		TypeChecking       *struct{ ExpressionWarnings []json.RawMessage }
	}
}

func (m *cnpgMaterialGrants) confirmGuard(ctx context.Context, token string, namespace dbordereffect.NamespaceTarget, owner cnpgMaterialGrantOwner) error {
	policy, err := m.readGuard(ctx, token, "validatingadmissionpolicies", "ValidatingAdmissionPolicy")
	if err != nil {
		return err
	}
	template := strings.NewReplacer("'"+namespace.NamespaceUID+"'", "'@NAMESPACE_UID@'", "'"+m.reader.UID+"'", "'@CAPTURE_UID@'")
	normalized, err := jcs.Transform([]byte(template.Replace(string(policy.Spec))))
	hash := sha256.Sum256(normalized)
	want := cnpgMaterialGrantGuardSpecHash
	if m.migration {
		want = cnpgMigrationMaterialGrantGuardSpecHash
	}
	if err != nil || hex.EncodeToString(hash[:]) != want || policy.Status.TypeChecking == nil ||
		len(policy.Status.TypeChecking.ExpressionWarnings) != 0 || policy.Metadata.Generation != policy.Status.ObservedGeneration {
		return dborderowner.ErrDenied
	}
	binding, err := m.readGuard(ctx, token, "validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding")
	if err != nil {
		return err
	}
	normalized, err = jcs.Transform(binding.Spec)
	expected := []byte(`{"policyName":"iori-cnpg-material-grants","validationActions":["Deny"]}`)
	if err != nil || !reflect.DeepEqual(normalized, expected) || binding.Metadata.UID == policy.Metadata.UID {
		return dborderowner.ErrDenied
	}
	return m.probeGuard(ctx, token, namespace.Namespace, owner)
}

func (m *cnpgMaterialGrants) readGuard(ctx context.Context, token, resource, kind string) (cnpgMaterialGrantGuardObject, error) {
	var object cnpgMaterialGrantGuardObject
	raw, code, err := m.exchange(ctx, token, http.MethodGet, "/apis/"+cnpgMaterialGrantGuardVersion+"/"+resource+"/"+cnpgMaterialGrantGuardName, nil)
	if err != nil || code != http.StatusOK || json.Unmarshal(raw, &object) != nil ||
		object.APIVersion != cnpgMaterialGrantGuardVersion || object.Kind != kind || object.Metadata.Name != cnpgMaterialGrantGuardName ||
		object.Metadata.Namespace != "" || !jwsv1.ValidJTI(object.Metadata.UID) || !jwsv1.ValidID(object.Metadata.ResourceVersion) ||
		object.Metadata.ResourceVersion == "0" || object.Metadata.Generation < 1 || object.Metadata.DeletionTimestamp != nil {
		return cnpgMaterialGrantGuardObject{}, dborderowner.ErrUnavailable
	}
	return object, nil
}

func (m *cnpgMaterialGrants) probeGuard(ctx context.Context, token, namespace string, owner cnpgMaterialGrantOwner) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	name := "iori-cnpg-grant-canary-" + id.String()
	role := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "Role",
		Metadata: cnpgMaterialGrantMeta{Name: name, Namespace: namespace, OwnerReferences: []cnpgMaterialGrantOwner{owner}}}
	body, err := json.Marshal(role)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	raw, code, err := m.exchange(ctx, token, http.MethodPost, cnpgMaterialGrantCollection("roles", namespace)+
		"?dryRun=All&fieldManager="+name+"&fieldValidation=Strict", body)
	var status struct {
		APIVersion, Kind, Message, Reason string
		Code                              int
	}
	if err != nil || code != http.StatusForbidden || json.Unmarshal(raw, &status) != nil ||
		status.APIVersion != "v1" || status.Kind != "Status" || status.Reason != "Forbidden" || status.Code != http.StatusForbidden ||
		!strings.Contains(status.Message, "ValidatingAdmissionPolicy 'iori-cnpg-material-grants'") ||
		!strings.HasSuffix(status.Message, "Iori CNPG material grant denied "+name) {
		return dborderowner.ErrDenied
	}
	return nil
}

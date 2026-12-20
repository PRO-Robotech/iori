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
	cnpgMigrationMaterialGrantGuardSpecHash = "3613564b5dc0b237bd12c2976bc57371cb47ba4e2c03244f5873043fd4a62177"
	cnpgMaterialGrantGuardName              = "iori-cnpg-material-grants"
	cnpgMaterialGrantGuardVersion           = "admissionregistration.k8s.io/v1"
	cnpgMaterialGrantGuardSpecHash          = "bbaae7d5e48049ba6f741548ed370efeda6b7648196cb9d64216d8fc25a103eb"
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

func (m *cnpgMaterialGrants) confirmGuard(ctx context.Context, token string, namespace dbordereffect.NamespaceTarget,
	owner cnpgMaterialGrantOwner, actor dbordereffect.WriterIdentity, slot string, migration bool,
) error {
	policy, err := m.readGuard(ctx, token, "validatingadmissionpolicies", "ValidatingAdmissionPolicy")
	if err != nil {
		return err
	}
	template := strings.NewReplacer("'"+namespace.NamespaceUID+"'", "'@NAMESPACE_UID@'", "'"+actor.UID+"'", "'@CAPTURE_UID@'")
	normalized, err := jcs.Transform([]byte(template.Replace(string(policy.Spec))))
	hash := sha256.Sum256(normalized)
	want := cnpgMaterialGrantGuardSpecHash
	if migration {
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
	return m.probeGuard(ctx, token, namespace.Namespace, slot, owner)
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

func (m *cnpgMaterialGrants) probeGuard(ctx context.Context, token, namespace, slot string, owner cnpgMaterialGrantOwner) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	name := "iori-cnpg-grant-canary-" + id.String()
	role := cnpgMaterialGrantObject{APIVersion: cnpgMaterialGrantAPIVersion, Kind: "Role",
		Metadata: cnpgMaterialGrantMeta{Name: slot, Namespace: namespace, OwnerReferences: []cnpgMaterialGrantOwner{owner}}}
	body, err := json.Marshal(role)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	raw, code, err := m.exchange(ctx, token, http.MethodPatch, cnpgMaterialGrantCollection("roles", namespace)+"/"+slot+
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

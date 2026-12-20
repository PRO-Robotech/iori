// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

type BaoDatabaseEnrollmentVerifiedReadback struct {
	Receipt                 DatabaseEnrollmentReceipt
	OpenBaoServerSPKISHA256 [sha256.Size]byte
	IssuerSPKISHA256        [sha256.Size]byte
	ValidUntil              time.Time
}

// VerifyBaoDatabaseEnrollmentReadback reconstructs the original receipt from
// live OpenBao records and the pinned issuer. Its input has no access tokens
// and carries no caller-provided desired receipt or enrollment plan.
func VerifyBaoDatabaseEnrollmentReadback(scope dborderowner.Scope, generation string, anchors map[string]string,
	native dbordereffect.OpenBaoDatabaseEnrollmentNativeReadback,
) (BaoDatabaseEnrollmentVerifiedReadback, error) {
	var none BaoDatabaseEnrollmentVerifiedReadback
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	now := time.Now()
	if err != nil || native.ServerSPKISHA256 == ([sha256.Size]byte{}) || native.ObservedAt.IsZero() || now.Before(native.ObservedAt) ||
		!now.Before(native.ValidUntil) || native.ValidUntil.Sub(native.ObservedAt) > dborderowner.DatabaseProviderProbeLifetime {
		return none, dborderowner.ErrUnavailable
	}
	issuer := databaseEnrollmentIssuer(anchors)
	if issuer == nil || !sameKindPKICert(native.IssuerPEM, issuer) || !sameKindPKICert(native.ClosingIssuerPEM, issuer) {
		return none, dborderowner.ErrDenied
	}
	issuerPin := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	if native.ServerSPKISHA256 == issuerPin {
		return none, dborderowner.ErrDenied
	}
	var certificates DatabaseEnrollmentCertificates
	public := [...]*string{&certificates.Provisioner, &certificates.AuthMountRead, &certificates.RoleRead,
		&certificates.PolicyRead, &certificates.AccessorLookup, &certificates.BindingMountRead}
	for i, record := range native.Roles {
		*public[i], _ = record.Certificate["certificate"].(string)
	}
	roles, err := databaseEnrollmentRoles(names, certificates, issuer)
	if err != nil {
		return none, dborderowner.ErrDenied
	}
	planDigest, err := databaseEnrollmentPlanDigest(roles)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	issuerHex := hex.EncodeToString(issuerPin[:])
	labels := map[string]string{"iori_database_generation": generation, "iori_database_plan_sha256": planDigest, "iori_database_issuer_sha256": issuerHex}
	namespaceID := verifiedDatabaseEnrollmentNamespace(native.Namespace, names.Namespace, labels)
	if namespaceID == "" || namespaceID != verifiedDatabaseEnrollmentNamespace(native.ClosingNamespace, names.Namespace, labels) {
		return none, dborderowner.ErrDenied
	}
	primary := verifiedDatabaseEnrollmentKVMount(native.PrimaryMount, native.PrimaryConfig)
	binding := verifiedDatabaseEnrollmentKVMount(native.BindingMount, native.BindingConfig)
	auth := databaseEnrollmentMountAccessor(native.AuthMount, "cert", "auth_cert_")
	if primary == "" || binding == "" || primary == binding || auth == "" {
		return none, dborderowner.ErrDenied
	}
	validUntil := earlierDatabaseEnrollmentDeadline(native.ValidUntil, issuer.NotAfter)
	identities := make([]DatabaseEnrollmentIdentity, 0, len(roles))
	for i, role := range roles {
		identity, expiry, valid := verifiedDatabaseEnrollmentNativeRole(native.Roles[i], role, auth, generation)
		if !valid {
			return none, dborderowner.ErrDenied
		}
		validUntil = earlierDatabaseEnrollmentDeadline(validUntil, expiry)
		identities = append(identities, identity)
	}
	receipt := DatabaseEnrollmentReceipt{Version: 1, Scope: scope, Generation: generation, Namespace: names.Namespace, NamespaceID: namespaceID,
		PrimaryMount: databasePrimaryMount, PrimaryAccessor: primary, BindingMount: databaseBindingMount, BindingAccessor: binding,
		AuthMount: databaseCertMount, AuthMountAccessor: auth, OrderPrefix: names.OrderPrefix, IssuerSPKI: issuerHex, PlanSHA256: planDigest, Identities: identities}
	if _, err := DatabaseEnrollmentReceiptSHA256(receipt); err != nil || !time.Now().Before(validUntil) {
		return none, dborderowner.ErrUnavailable
	}
	return BaoDatabaseEnrollmentVerifiedReadback{Receipt: receipt, OpenBaoServerSPKISHA256: native.ServerSPKISHA256,
		IssuerSPKISHA256: issuerPin, ValidUntil: validUntil.UTC()}, nil
}

func databaseEnrollmentPlanDigest(roles []databaseEnrollmentRole) (string, error) {
	type rolePlan struct {
		Name        string            `json:"name"`
		Certificate [sha256.Size]byte `json:"certificateSha256"`
		Paths       map[string]any    `json:"paths"`
	}
	plan := make([]rolePlan, 0, len(roles))
	for _, role := range roles {
		plan = append(plan, rolePlan{Name: role.name, Certificate: sha256.Sum256(decodeKindPKIPEM(role.certificate, "CERTIFICATE")), Paths: role.paths})
	}
	document, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte("iori/database/openbao/initial-enrollment/v1\x00"), document...))
	return hex.EncodeToString(digest[:]), nil
}

func verifiedDatabaseEnrollmentNamespace(data map[string]any, namespace string, expected map[string]string) string {
	id, _ := data["id"].(string)
	metadata, _ := data["custom_metadata"].(map[string]any)
	if !jwsv1.ValidID(id) || id == "root" || data["path"] != namespace+"/" || data["locked"] != false || data["tainted"] != false ||
		!exactDatabaseMetadata(metadata, expected) {
		return ""
	}
	return id
}

func verifiedDatabaseEnrollmentKVMount(mount, config map[string]any) string {
	options, _ := mount["options"].(map[string]any)
	settings, _ := mount["config"].(map[string]any)
	if options["version"] != "2" || config["cas_required"] != true || settings == nil ||
		!databaseDataEmptyArray(settings["audit_non_hmac_request_keys"]) || !databaseDataEmptyArray(settings["audit_non_hmac_response_keys"]) {
		return ""
	}
	return databaseEnrollmentMountAccessor(mount, "kv", "kv_")
}

func verifiedDatabaseEnrollmentNativeRole(record dbordereffect.OpenBaoDatabaseEnrollmentNativeRole, role databaseEnrollmentRole,
	authAccessor, generation string,
) (DatabaseEnrollmentIdentity, time.Time, bool) {
	var none DatabaseEnrollmentIdentity
	if record.Name != role.name || !verifiedDatabaseEnrollmentNativePolicy(record.Policy, role) ||
		!verifiedDatabaseEnrollmentNativeCertRole(record.Certificate, role) {
		return none, time.Time{}, false
	}
	entity := record.Entity
	id, _ := entity["id"].(string)
	metadata, _ := entity["metadata"].(map[string]any)
	labels := map[string]string{"iori_database_generation": generation, "iori_database_role": role.name}
	if !jwsv1.ValidID(id) || entity["name"] != role.name || entity["disabled"] != false || !databaseDataEmptyArray(entity["policies"]) ||
		!databaseDataEmptyArray(entity["direct_group_ids"]) || !databaseDataEmptyArray(entity["inherited_group_ids"]) ||
		!databaseDataEmptyArray(entity["group_ids"]) || !exactDatabaseMetadata(metadata, labels) ||
		!exactDatabaseEnrollmentAlias(entity, role.name, authAccessor) {
		return none, time.Time{}, false
	}
	leaf, err := x509.ParseCertificate(decodeKindPKIPEM(role.certificate, "CERTIFICATE"))
	if err != nil {
		return none, time.Time{}, false
	}
	return DatabaseEnrollmentIdentity{Role: role.name, Policy: role.name, EntityID: id, SPKISHA256: role.spki}, leaf.NotAfter, true
}

func verifiedDatabaseEnrollmentNativePolicy(data map[string]any, role databaseEnrollmentRole) bool {
	if data["name"] != role.name || data["cas_required"] != true || data["expiration"] != nil ||
		(data["allow_wildcards_in_identity_templates"] != nil && data["allow_wildcards_in_identity_templates"] != false) ||
		(data["allow_slashes_in_identity_templates"] != nil && data["allow_slashes_in_identity_templates"] != false) {
		return false
	}
	policy, _ := data["policy"].(string)
	document, err := databaseEnrollmentPolicyDocument(role)
	if err != nil {
		return false
	}
	want, err := nativecreate.DecodeObject(document)
	actual, decodeErr := nativecreate.DecodeObject([]byte(policy))
	return err == nil && decodeErr == nil && reflect.DeepEqual(want, actual)
}

func verifiedDatabaseEnrollmentNativeCertRole(data map[string]any, role databaseEnrollmentRole) bool {
	const ttl, zero = json.Number("30"), json.Number("0")
	return (data["name"] == nil || data["name"] == role.name) && reflect.DeepEqual(data["allowed_common_names"], []any{role.name}) &&
		reflect.DeepEqual(data["token_policies"], []any{role.name}) && data["token_no_default_policy"] == true &&
		data["token_type"] == "service" && data["token_num_uses"] == zero && data["token_period"] == zero &&
		data["token_ttl"] == ttl && data["token_max_ttl"] == ttl && data["token_explicit_max_ttl"] == ttl
}

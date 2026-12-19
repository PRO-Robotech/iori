// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

var databaseDataNativeRole = regexp.MustCompile(`^db-data-[a-z2-7]{52}$`)

func (b databaseEnrollmentClient) provisionDatabaseData(ctx context.Context, reader, writer string, plan databaseDataEnrollmentPlan) (
	dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error,
) {
	var none dborderowner.OpenBaoDatabaseDataIssuerEnrollment
	p := plan.desired.Publication
	role, base := plan.role.name, p.Vault.Namespace+"/"
	checkPublication := b.checkWrite
	if checkPublication == nil || reader == "" || writer == "" || reader == writer {
		return none, errors.New("OpenBao database data enrollment requires separate confirmed controller authorities")
	}
	if err := b.verifyDatabaseDataRoute(ctx, reader, p); err != nil {
		return none, err
	}
	b.checkWrite = func(ctx context.Context) (time.Time, error) {
		until, err := checkPublication(ctx)
		if err != nil {
			return time.Time{}, err
		}
		return until, b.verifyDatabaseDataRoute(ctx, reader, p)
	}
	const authPath = "sys/mounts/auth/" + databaseDataCertMount
	ttl := dborderowner.OpenBaoDatabaseDataMaxTokenTTL
	auth, err := b.ensureDatabaseEnrollmentInventoryEntry(ctx, reader, writer, base+"sys/auth", databaseDataCertMount+"/",
		base+"sys/auth/"+databaseDataCertMount, map[string]any{"type": "cert", "local": false, "config": map[string]any{
			"case_sensitive_alias": true, "token_type": "service", "default_lease_ttl": ttl.String(), "max_lease_ttl": ttl.String(),
		}}, func(data map[string]any) bool { return matchDatabaseDataAuthMount(data, ttl) })
	if err != nil {
		return none, err
	}
	accessor := auth["accessor"].(string)
	checkRoute := b.checkWrite
	checkMount := func(ctx context.Context) error {
		mount, err := b.readDatabaseEnrollmentRecord(ctx, reader, base+authPath)
		if err != nil || !matchDatabaseDataAuthMount(mount, ttl) || mount["accessor"] != accessor {
			return errors.Join(errors.New("OpenBao database data auth mount changed during enrollment"), err)
		}
		return nil
	}
	b.checkWrite = func(ctx context.Context) (time.Time, error) {
		until, err := checkRoute(ctx)
		if err != nil {
			return time.Time{}, err
		}
		return until, checkMount(ctx)
	}
	if err := checkMount(ctx); err != nil {
		return none, err
	}
	if err := b.verifyDatabaseDataCertCatalog(ctx, reader, base, role); err != nil {
		return none, err
	}
	policyPath := base + "sys/policies/acl/" + role
	entityPath := base + "identity/entity/name/" + role
	certPath := base + databaseDataCertCatalog + "/" + role
	labels := map[string]string{"iori_database_generation": p.Enrollment.Generation, "iori_database_role": role}
	checkEntity := func(data map[string]any) bool {
		return matchDatabaseDataEntity(data, role, p.Enrollment.NamespaceID, labels) &&
			(databaseDataEmptyArray(data["aliases"]) || databaseDataAliasID(data, role, accessor, p.Enrollment.NamespaceID) != "")
	}
	checkPolicy := func(data map[string]any) bool { return databaseDataPolicyVersion(data, role, plan.policy) >= 0 }
	checkCert := func(data map[string]any) bool {
		return matchDatabaseDataCertificate(data, plan.role, plan.certificate.Raw, ttl)
	}
	cert, err := b.readDatabaseEnrollmentRecord(ctx, reader, certPath)
	if err != nil || (cert != nil && !checkCert(cert)) {
		return none, errors.Join(errors.New("OpenBao database data cert role conflicts with the confirmed publication"), err)
	}
	policy, err := b.readDatabaseEnrollmentRecord(ctx, reader, policyPath)
	if err != nil || (policy != nil && !checkPolicy(policy)) || (cert != nil && policy == nil) {
		return none, errors.Join(errors.New("OpenBao database data policy conflicts with the confirmed publication"), err)
	}
	entity, err := b.readDatabaseEnrollmentRecord(ctx, reader, entityPath)
	if err != nil || (entity != nil && !checkEntity(entity)) {
		return none, errors.Join(errors.New("OpenBao database data identity conflicts with the confirmed publication"), err)
	}
	alias, err := b.readDatabaseEnrollmentAlias(ctx, reader, base, accessor, role)
	entityID, _ := entity["id"].(string)
	aliasID := databaseDataAliasID(entity, role, accessor, p.Enrollment.NamespaceID)
	if err != nil || (alias != nil && (entityID == "" || alias["id"] != entityID || aliasID == "")) ||
		(!databaseDataEmptyArray(entity["aliases"]) && (aliasID == "" || alias == nil)) || (cert != nil && aliasID == "") {
		return none, errors.Join(errors.New("OpenBao database data certificate alias conflicts with the confirmed publication"), err)
	}
	if policy == nil {
		policy, err = b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, policyPath, policyPath,
			map[string]any{"policy": plan.policy, "cas": "-1", "cas_required": true}, checkPolicy)
		if err != nil {
			return none, err
		}
	}
	if entity == nil {
		entity, err = b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, entityPath, entityPath,
			map[string]any{"metadata": labels, "disabled": false}, checkEntity)
		if err != nil {
			return none, err
		}
		entityID = entity["id"].(string)
		aliasID = databaseDataAliasID(entity, role, accessor, p.Enrollment.NamespaceID)
	}
	if aliasID == "" {
		// Alias creation has its own lookup so an existing native alias is
		// never deliberately rebound to another entity.
		readAlias := func() (map[string]any, error) {
			found, err := b.readDatabaseEnrollmentAlias(ctx, reader, base, accessor, role)
			if err != nil || found == nil {
				return nil, err
			}
			data, err := b.readDatabaseEnrollmentRecord(ctx, reader, entityPath)
			if err != nil || found["id"] != entityID || data["id"] != entityID {
				return nil, errors.Join(errors.New("OpenBao database data alias no longer belongs to the confirmed entity"), err)
			}
			return data, nil
		}
		if _, err := b.ensureDatabaseEnrollmentState(ctx, writer, base+"identity/entity-alias",
			map[string]string{"name": role, "canonical_id": entityID, "mount_accessor": accessor}, readAlias,
			func(data map[string]any) bool {
				return checkEntity(data) && data["id"] == entityID && databaseDataAliasID(data, role, accessor, p.Enrollment.NamespaceID) != ""
			}); err != nil {
			return none, err
		}
	}
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, certPath, certPath, databaseDataCertificateParameters(plan.role), checkCert); err != nil {
		return none, err
	}
	entity, err = b.readDatabaseEnrollmentRecord(ctx, reader, entityPath)
	aliasID = databaseDataAliasID(entity, role, accessor, p.Enrollment.NamespaceID)
	if err != nil || !checkEntity(entity) || entity["id"] != entityID || aliasID == "" {
		return none, errors.Join(errors.New("OpenBao database data identity changed during enrollment"), err)
	}
	version := databaseDataPolicyVersion(policy, role, plan.policy)
	current, err := b.readDatabaseEnrollmentRecord(ctx, reader, policyPath)
	if err != nil || databaseDataPolicyVersion(current, role, plan.policy) != version {
		return none, errors.Join(errors.New("OpenBao database data policy changed during enrollment"), err)
	}
	if err := b.verifyDatabaseDataRoute(ctx, reader, p); err != nil {
		return none, err
	}
	if err := checkMount(ctx); err != nil {
		return none, err
	}
	if err := b.verifyDatabaseDataCertCatalog(ctx, reader, base, role); err != nil {
		return none, err
	}
	return dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: p.Binding.SourceID, Enrollment: p.Enrollment,
		AuthMountAccessor: accessor, EntityID: entityID, AliasID: aliasID, CertificateSHA256: sha256.Sum256(plan.certificate.Raw),
		PolicyVersion: version, TokenTTL: ttl}, nil
}

func (b baoClient) verifyDatabaseDataRoute(ctx context.Context, reader string, p dborderowner.Publication) error {
	namespace, err := b.readDatabaseEnrollmentRecord(ctx, reader, databaseEnrollmentNamespacePath(p.Vault.Namespace))
	labels, _ := namespace["custom_metadata"].(map[string]any)
	if err != nil || namespace["id"] != p.Enrollment.NamespaceID || namespace["path"] != p.Vault.Namespace+"/" ||
		namespace["locked"] != false || namespace["tainted"] != false || labels["iori_database_generation"] != p.Enrollment.Generation {
		return errors.Join(errors.New("OpenBao database data namespace differs from the confirmed publication"), err)
	}
	mount, err := b.readDatabaseEnrollmentRecord(ctx, reader, p.Vault.Namespace+"/sys/mounts/"+databaseBindingMount)
	options, _ := mount["options"].(map[string]any)
	if err != nil || databaseEnrollmentMountAccessor(mount, "kv", "kv_") != p.Enrollment.MountAccessor || options["version"] != "2" {
		return errors.Join(errors.New("OpenBao database data KV mount differs from the confirmed publication"), err)
	}
	return ctx.Err()
}

func (b baoClient) verifyDatabaseDataCertCatalog(ctx context.Context, reader, base, role string) error {
	path := base + databaseDataCertCatalog
	catalog, err := b.observeDatabaseEnrollment(ctx, "LIST", reader, path, nil)
	if err != nil || catalog == nil {
		return err
	}
	keys, ok := catalog["keys"].([]any)
	if !ok {
		return errors.New("invalid OpenBao database data certificate catalog")
	}
	for _, key := range keys {
		name, _ := key.(string)
		if !databaseDataNativeRole.MatchString(name) {
			return errors.New("unexpected role in the OpenBao database data certificate catalog")
		}
		if name == role {
			continue
		}
		data, err := b.readDatabaseEnrollmentRecord(ctx, reader, path+"/"+name)
		policies, ok := data["token_policies"].([]any)
		legacy, _ := data["policies"].([]any)
		if err != nil || !ok || slices.Contains(policies, any(role)) || slices.Contains(legacy, any(role)) {
			return errors.Join(errors.New("OpenBao database data policy already has another certificate role binding"), err)
		}
	}
	return nil
}

func matchDatabaseDataAuthMount(data map[string]any, ttl time.Duration) bool {
	config, _ := data["config"].(map[string]any)
	seconds := json.Number(strconv.FormatInt(int64(ttl/time.Second), 10))
	return len(databaseEnrollmentMountAccessor(data, "cert", "auth_cert_")) > len("auth_cert_") &&
		config["case_sensitive_alias"] == true && (config["token_type"] == "service" || config["token_type"] == "default-service") &&
		config["default_lease_ttl"] == seconds && config["max_lease_ttl"] == seconds
}

func databaseDataPolicyVersion(data map[string]any, role, document string) int64 {
	version, _ := data["version"].(json.Number)
	value, err := version.Int64()
	_, expires := data["expiration"]
	if err != nil || value < 0 || data["name"] != role || data["policy"] != document || data["cas_required"] != true || expires ||
		data["allow_wildcards_in_identity_templates"] != false || data["allow_slashes_in_identity_templates"] != false {
		return -1
	}
	return value
}

func matchDatabaseDataCertificate(data map[string]any, role databaseEnrollmentRole, leaf []byte, ttl time.Duration) bool {
	cert, _ := data["certificate"].(string)
	if len(leaf) == 0 || !bytes.Equal(decodeKindPKIPEM(cert, "CERTIFICATE"), leaf) || data["display_name"] != role.name ||
		!reflect.DeepEqual(data["allowed_common_names"], []any{role.name}) || !reflect.DeepEqual(data["token_policies"], []any{role.name}) ||
		data["token_no_default_policy"] != true || data["token_type"] != "service" || data["token_num_uses"] != json.Number("1") ||
		data["token_period"] != json.Number("0") || (data["policies"] != nil && !reflect.DeepEqual(data["policies"], []any{role.name})) {
		return false
	}
	for _, field := range []string{"token_ttl", "token_max_ttl", "token_explicit_max_ttl"} {
		value, _ := data[field].(json.Number)
		seconds, err := value.Int64()
		if err != nil || seconds != int64(ttl/time.Second) {
			return false
		}
	}
	for _, field := range []string{"allowed_names", "allowed_dns_sans", "allowed_email_sans", "allowed_uri_sans", "allowed_organizational_units",
		"required_extensions", "allowed_metadata_extensions", "token_bound_cidrs", "bound_cidrs", "ocsp_servers_override"} {
		if !databaseDataEmptyArray(data[field]) {
			return false
		}
	}
	for _, field := range []string{"token_strictly_bind_ip", "ocsp_enabled", "ocsp_fail_open", "ocsp_query_all_servers"} {
		if data[field] != nil && data[field] != false {
			return false
		}
	}
	return data["ocsp_ca_certificates"] == nil || data["ocsp_ca_certificates"] == ""
}

func matchDatabaseDataEntity(data map[string]any, role, namespaceID string, labels map[string]string) bool {
	id, _ := data["id"].(string)
	metadata, _ := data["metadata"].(map[string]any)
	if data["name"] != role || data["disabled"] != false || !validDatabaseDataIdentityID(id, namespaceID) || !exactDatabaseMetadata(metadata, labels) {
		return false
	}
	for _, key := range []string{"policies", "group_ids", "direct_group_ids", "inherited_group_ids", "merged_entity_ids"} {
		if !databaseDataEmptyArray(data[key]) {
			return false
		}
	}
	return true
}

func databaseDataAliasID(entity map[string]any, role, accessor, namespaceID string) string {
	aliases, _ := entity["aliases"].([]any)
	if len(aliases) != 1 {
		return ""
	}
	alias, _ := aliases[0].(map[string]any)
	id, _ := alias["id"].(string)
	entityID, _ := entity["id"].(string)
	if !validDatabaseDataIdentityID(id, namespaceID) || id == entityID || alias["name"] != role || alias["mount_accessor"] != accessor ||
		alias["canonical_id"] != entityID || alias["mount_type"] != "cert" || alias["mount_path"] != "auth/"+databaseDataCertMount+"/" ||
		alias["local"] != false || !databaseDataEmptyArray(alias["merged_from_canonical_ids"]) {
		return ""
	}
	return id
}

func validDatabaseDataIdentityID(id, namespaceID string) bool {
	prefix, ok := strings.CutSuffix(id, "."+namespaceID)
	parsed, err := uuid.Parse(prefix)
	return ok && err == nil && parsed != uuid.Nil && parsed.String() == prefix
}

func databaseDataEmptyArray(data any) bool {
	list, ok := data.([]any)
	return data == nil || (ok && len(list) == 0)
}

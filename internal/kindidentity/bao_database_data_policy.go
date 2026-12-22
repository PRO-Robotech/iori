// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const databaseDataCertMount = dborderowner.OpenBaoDatabaseDataAuthMount
const databaseDataCertCatalog = "auth/" + databaseDataCertMount + "/certs"

func databaseDataEnrollmentDelegation(plan databaseDataEnrollmentPlan) (DatabaseEnrollmentDelegation, error) {
	child, _ := strings.CutPrefix(plan.desired.Publication.Vault.Namespace, databaseidentity.OpenBaoParentNamespace+"/")
	base := child + "/"
	role := plan.role.name
	spec := plan.auth()
	domain := "iori/database/openbao/data-delegation/v1"
	if spec.config != nil {
		domain = "iori/database/openbao/data-delegation/kubernetes/v1"
	}
	digest := sha256.Sum256([]byte(domain + "\x00" + child + "\x00" + role))
	prefix := databaseEnrollmentRoleNamePrefix + hex.EncodeToString(digest[:16])
	policyPath := base + "sys/policies/acl/" + role
	rolePath := base + spec.catalog + "/" + role
	entityPath := base + "identity/entity/name/" + spec.entityName
	reader := map[string]databaseEnrollmentACL{
		"sys/namespaces/" + child:                                databaseEnrollmentRead("sudo"),
		base + "sys/mounts/" + databaseBindingMount:              databaseEnrollmentRead("sudo"),
		base + "sys/auth":                                        databaseEnrollmentRead("sudo"),
		base + "sys/mounts/auth/" + spec.mount:                   databaseEnrollmentRead("sudo"),
		"sys/policies/acl/" + prefix + "-r":                      databaseEnrollmentRead(),
		"sys/policies/acl/" + prefix + "-w":                      databaseEnrollmentRead(),
		"auth/" + FoundationAuthMount + "/role/" + prefix + "-r": databaseEnrollmentRead(),
		"auth/" + FoundationAuthMount + "/role/" + prefix + "-w": databaseEnrollmentRead(),
		base + spec.catalog:                                      {Capabilities: []string{"list"}},
		base + spec.catalog + "/db-data-*":                       databaseEnrollmentRead(),
		rolePath:                                                 databaseEnrollmentRead(),
		policyPath:                                               databaseEnrollmentRead(),
		entityPath:                                               databaseEnrollmentRead(),
		base + "identity/lookup/entity": {Capabilities: []string{"update"}, Required: []string{"alias_mount_accessor", "alias_name"},
			Allowed: map[string][]any{"alias_mount_accessor": {}, "alias_name": {spec.aliasName}}},
	}
	parameters := make(map[string][]any)
	for field, value := range spec.parameters {
		parameters[field] = []any{value}
	}
	writer := map[string]databaseEnrollmentACL{
		base + "sys/auth/" + spec.mount: databaseEnrollmentWrite(map[string][]any{
			"type": {spec.kind}, "local": {false}, "config": {},
		}, "sudo"),
		policyPath: databaseEnrollmentWrite(map[string][]any{"policy": {plan.policy}, "cas": {"-1"}, "cas_required": {true}}),
		rolePath:   databaseEnrollmentWrite(parameters),
		entityPath: databaseEnrollmentWrite(map[string][]any{"metadata": {}, "disabled": {false}}),
		base + "identity/entity-alias": databaseEnrollmentWrite(map[string][]any{
			"name": {spec.aliasName}, "canonical_id": {}, "mount_accessor": {},
		}),
	}
	if spec.config != nil {
		path := base + "auth/" + spec.mount + "/config"
		configFields := make(map[string][]any, len(spec.config))
		for field, value := range spec.config {
			configFields[field] = []any{value}
		}
		reader[path] = databaseEnrollmentRead()
		writer[path] = databaseEnrollmentWrite(configFields)
	}
	readRole, err := newDatabaseEnrollmentKubernetesRole(prefix+"-r", reader)
	if err != nil {
		return DatabaseEnrollmentDelegation{}, err
	}
	writeRole, err := newDatabaseEnrollmentKubernetesRole(prefix+"-w", writer)
	return DatabaseEnrollmentDelegation{Reader: readRole, Writer: writeRole}, err
}

func databaseDataCertificateParameters(role databaseEnrollmentRole) map[string]any {
	ttl := dborderowner.OpenBaoDatabaseDataMaxTokenTTL.String()
	return map[string]any{
		"display_name": role.name, "certificate": role.certificate, "allowed_common_names": role.name, "token_policies": role.name,
		"token_type": "service", "token_no_default_policy": true, "token_num_uses": "1", "token_period": "0s",
		"token_ttl": ttl, "token_max_ttl": ttl, "token_explicit_max_ttl": ttl,
	}
}

// ForDataEnrollment supplies the same two projected issuer JWTs and scoped
// TokenRequests as the Environment enrollment. The exact publication must be
// confirmed before each audience can receive its bound JWT.
func (s *BaoDatabaseEnrollmentTokenSource) ForDataEnrollment(cfg DatabaseDataEnrollmentReconcileConfig, desired DatabaseDataEnrollmentDesired) (
	DatabaseEnrollmentKubernetesJWT, error,
) {
	if s == nil || s.api.client == nil || cfg.Confirm == nil {
		return nil, errors.New("OpenBao database token source requires live data publication confirmation")
	}
	plan, err := planDatabaseDataEnrollment(cfg, desired)
	if err != nil {
		return nil, err
	}
	projected := map[string]string{
		DatabaseEnrollmentPolicyIssuerRole: s.policyTokenPath,
		DatabaseEnrollmentRoleIssuerRole:   s.roleTokenPath,
	}
	return func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		path, isIssuer := projected[role]
		if ctx == nil || audience != (FoundationRole{Name: role}).Audience() ||
			(!isIssuer && role != plan.delegation.Reader.Name && role != plan.delegation.Writer.Name) {
			return "", time.Time{}, errDatabaseKubernetesAudience
		}
		fact, err := confirmDatabaseDataEnrollment(ctx, cfg, desired)
		if err != nil {
			return "", time.Time{}, err
		}
		if !fact.Assignment.sameAssignment(before) {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		until := plan.limit(fact.Assignment.ValidUntil)
		return s.enrollmentCredential(ctx, path, audience, until)
	}, nil
}

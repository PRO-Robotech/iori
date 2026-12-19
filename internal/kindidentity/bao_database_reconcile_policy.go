// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

const (
	DatabaseEnrollmentAuthorizationTTLSeconds = 30
	databaseEnrollmentRoleNamePrefix          = "iori-db-enroll-"
	databaseEnrollmentAuthPrefix              = dbordereffect.DatabaseEnrollmentParentNamespace + "/auth/" + FoundationAuthMount
	databaseEnrollmentPolicyPrefix            = dbordereffect.DatabaseEnrollmentParentNamespace + "/sys/policies/acl/"
)

// DatabaseEnrollmentKubernetesRole is a native role and its exact ACL for
// the installation's trusted delegation authority to install in OpenBao.
type DatabaseEnrollmentKubernetesRole struct {
	Name       string
	Audience   string
	RolePath   string
	RoleBody   json.RawMessage
	PolicyPath string
	PolicyBody json.RawMessage
}

// DatabaseEnrollmentDelegation is confined to one Environment namespace and
// enrollment generation. The controller uses Kubernetes auth to obtain each
// short batch token from OpenBao when it reconciles.
type DatabaseEnrollmentDelegation struct {
	Reader DatabaseEnrollmentKubernetesRole
	Writer DatabaseEnrollmentKubernetesRole
}

// PlanDatabaseEnrollmentDelegation exposes the native OpenBao ACL and roles
// to the trusted installation authority. Each ACL names precisely the API
// resources used for one Environment and for its six pinned leaves. The
// installation authorizes these roles as part of that Environment's setup.
func PlanDatabaseEnrollmentDelegation(desired DatabaseEnrollmentDesired, anchors map[string]string) (DatabaseEnrollmentDelegation, error) {
	name, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		return DatabaseEnrollmentDelegation{}, err
	}
	issuer := databaseEnrollmentIssuer(anchors)
	if issuer == nil {
		return DatabaseEnrollmentDelegation{}, errors.New("invalid native D5 certificate issuer")
	}
	roles, err := databaseEnrollmentRoles(name, desired.Certificates, issuer)
	if err != nil {
		return DatabaseEnrollmentDelegation{}, err
	}
	return databaseEnrollmentDelegation(name, roles)
}

type databaseEnrollmentACL struct {
	Capabilities []string         `json:"capabilities"`
	Required     []string         `json:"required_parameters,omitempty"`
	Allowed      map[string][]any `json:"allowed_parameters,omitempty"`
	Denied       map[string][]any `json:"denied_parameters,omitempty"`
}

func databaseEnrollmentRead(verbs ...string) databaseEnrollmentACL {
	return databaseEnrollmentACL{Capabilities: append([]string{"read"}, verbs...)}
}

func databaseEnrollmentWrite(allowed map[string][]any, verbs ...string) databaseEnrollmentACL {
	return databaseEnrollmentACL{Capabilities: append([]string{"create", "update"}, verbs...),
		Required: slices.Sorted(maps.Keys(allowed)), Allowed: allowed}
}

func databaseEnrollmentDelegation(names dbordereffect.OpenBaoDatabaseEnrollmentNames, roles []databaseEnrollmentRole) (DatabaseEnrollmentDelegation, error) {
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	child := strings.TrimPrefix(names.Namespace, parent)
	namespacePath := "sys/namespaces/" + child
	base := child + "/"
	digest := sha256.Sum256([]byte(names.Namespace + "\x00" + names.Provisioner))
	prefix := databaseEnrollmentRoleNamePrefix + hex.EncodeToString(digest[:16])
	reader := map[string]databaseEnrollmentACL{
		namespacePath:                       databaseEnrollmentRead("sudo"),
		base + "sys/auth":                   databaseEnrollmentRead("sudo"),
		base + "sys/mounts":                 databaseEnrollmentRead("sudo"),
		"sys/policies/acl/" + prefix + "-r": databaseEnrollmentRead(),
		"sys/policies/acl/" + prefix + "-w": databaseEnrollmentRead(),
		"auth/" + FoundationAuthMount + "/role/" + prefix + "-r": databaseEnrollmentRead(),
		"auth/" + FoundationAuthMount + "/role/" + prefix + "-w": databaseEnrollmentRead(),
	}
	writer := map[string]databaseEnrollmentACL{
		namespacePath: databaseEnrollmentWrite(map[string][]any{"custom_metadata": {}}, "sudo"),
		base + "sys/auth/" + databaseCertMount: databaseEnrollmentWrite(map[string][]any{
			"type": {"cert"}, "local": {false}, "config": {},
		}, "sudo"),
	}
	for _, mount := range []string{databasePrimaryMount, databaseBindingMount} {
		reader[base+mount+"/config"] = databaseEnrollmentRead()
		writer[base+"sys/mounts/"+mount] = databaseEnrollmentWrite(map[string][]any{
			"type": {"kv"}, "options": {},
		}, "sudo")
		writer[base+mount+"/config"] = databaseEnrollmentWrite(map[string][]any{"cas_required": {true}})
	}
	identityNames := make([]any, 0, len(roles))
	for _, role := range roles {
		policyPath := base + "sys/policies/acl/" + role.name
		certPath := base + "auth/" + databaseCertMount + "/certs/" + role.name
		entityPath := base + "identity/entity/name/" + role.name
		for _, path := range []string{policyPath, certPath, entityPath} {
			reader[path] = databaseEnrollmentRead()
		}
		doc, err := databaseEnrollmentPolicyDocument(role)
		if err != nil {
			return DatabaseEnrollmentDelegation{}, err
		}
		writer[policyPath] = databaseEnrollmentWrite(map[string][]any{"policy": {string(doc)}, "cas": {"-1"}, "cas_required": {true}})
		cert := databaseEnrollmentCertificateParameters(role)
		allowed := make(map[string][]any, len(cert))
		for field, value := range cert {
			allowed[field] = []any{value}
		}
		writer[certPath] = databaseEnrollmentWrite(allowed)
		writer[entityPath] = databaseEnrollmentWrite(map[string][]any{"metadata": {}, "disabled": {false}})
		identityNames = append(identityNames, role.name)
	}
	reader[base+"identity/lookup/entity"] = databaseEnrollmentACL{Capabilities: []string{"update"},
		Required: []string{"alias_mount_accessor", "alias_name"},
		Allowed:  map[string][]any{"alias_mount_accessor": {}, "alias_name": identityNames}}
	writer[base+"identity/entity-alias"] = databaseEnrollmentWrite(map[string][]any{
		"name": identityNames, "canonical_id": {}, "mount_accessor": {},
	})
	readRole, err := newDatabaseEnrollmentKubernetesRole(prefix+"-r", reader)
	if err != nil {
		return DatabaseEnrollmentDelegation{}, err
	}
	writeRole, err := newDatabaseEnrollmentKubernetesRole(prefix+"-w", writer)
	return DatabaseEnrollmentDelegation{Reader: readRole, Writer: writeRole}, err
}

func newDatabaseEnrollmentKubernetesRole(name string, paths map[string]databaseEnrollmentACL) (DatabaseEnrollmentKubernetesRole, error) {
	auditor := FoundationAuditor()
	role := FoundationRole{Name: name, Namespace: auditor.Namespace, ServiceAccount: auditor.ServiceAccount}
	roleBody, err := json.Marshal(databaseEnrollmentKubernetesParameters(role.Name, role.Audience()))
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errors.New("could not encode OpenBao database Kubernetes role")
	}
	acl, err := json.Marshal(map[string]any{"path": paths})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errors.New("could not encode OpenBao database delegation paths")
	}
	policyBody, err := json.Marshal(map[string]any{"policy": string(acl), "cas": "-1", "cas_required": true})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, errors.New("could not encode OpenBao database delegation policy")
	}
	return DatabaseEnrollmentKubernetesRole{Name: name, Audience: role.Audience(),
		RolePath: databaseEnrollmentAuthPrefix + "/role/" + name, RoleBody: roleBody,
		PolicyPath: databaseEnrollmentPolicyPrefix + name, PolicyBody: policyBody}, nil
}

func databaseEnrollmentKubernetesParameters(name, audience string) map[string]string {
	controller := FoundationAuditor()
	ttl := strconv.Itoa(DatabaseEnrollmentAuthorizationTTLSeconds) + "s"
	return map[string]string{
		"bound_service_account_names": controller.ServiceAccount, "bound_service_account_namespaces": controller.Namespace,
		"audience": audience, "alias_name_source": FoundationTokenAliasSource, "token_policies": name, "token_no_default_policy": "true",
		"token_ttl": ttl, "token_max_ttl": ttl, "token_type": FoundationTokenType,
	}
}

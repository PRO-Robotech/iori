// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	// DatabaseDataProbeAudience is the sole audience of the infrastructure
	// controller's projected JWT for database profile readback.
	DatabaseDataProbeAudience = "iori://kind/iori-database-data-probe"

	databaseDataProbeRolePrefix = "iori-db-probe-"
	databaseDataProbeTokenTTL   = dborderowner.OpenBaoDatabaseDataMaxTokenTTL
)

var databaseDataProbeRoleName = regexp.MustCompile("^" + databaseDataProbeRolePrefix + "[0-9a-f]{32}$")

type databaseProbeAuth struct {
	identity FoundationRole
	audience string
}

func databaseDataProbeAuth() databaseProbeAuth {
	return databaseInfrastructureProbeAuth(DatabaseDataProbeAudience)
}

func databaseInfrastructureProbeAuth(audience string) databaseProbeAuth {
	return databaseProbeAuth{
		identity: FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-api"},
		audience: audience,
	}
}

type databaseDataProbeRoute struct {
	vault vaultkv.Endpoint
	path  string
	acl   string
	sudo  bool
}

func databaseDataProbeVaultMatchesScope(vault vaultkv.Endpoint, scope dborderowner.Scope) bool {
	a := scope.Address
	namespace := databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	return namespace != "" && vault.Namespace == namespace && vault.KVMount == databaseBindingMount &&
		vault.AuthMode == vaultkv.AuthProtectedOAuth && vault.Validate() == nil
}

func databaseDataProbeRoutes(pin dborderowner.OpenBaoDatabaseDataFencePin) ([]databaseDataProbeRoute, error) {
	native := pin.Enrollment
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(native.Enrollment.Generation, native.SourceID)
	mount, catalog, prefix := databaseDataCertMount, databaseDataCertCatalog, "auth_cert_"
	kubernetes := native.Kubernetes != (dborderowner.OpenBaoDatabaseDataKubernetesIdentity{})
	if kubernetes {
		if !native.Kubernetes.Valid(native.Enrollment.NamespaceID, native.Enrollment.Generation, native.SourceID) {
			return nil, dborderowner.ErrInvalid
		}
		mount = dborderowner.OpenBaoDatabaseDataKubernetesMount
		catalog, prefix = "auth/"+mount+"/role", "auth_kubernetes_"
	}
	accessor, hasAccessor := strings.CutPrefix(native.AuthMountAccessor, prefix)
	if err != nil || pin.Role != role || !databaseDataProbeVaultMatchesScope(pin.Vault, pin.Scope) ||
		!native.Enrollment.Valid() || !validDatabaseDataIdentityID(native.EntityID, native.Enrollment.NamespaceID) ||
		!hasAccessor || accessor == "" || !jwsv1.ValidID(native.AuthMountAccessor) {
		return nil, dborderowner.ErrInvalid
	}
	parent, child, _ := strings.Cut(pin.Vault.Namespace, "/")
	parentVault := pin.Vault
	parentVault.Namespace = parent
	namespacePath := "sys/namespaces/" + child
	childRoute := func(path string, sudo bool) databaseDataProbeRoute {
		return databaseDataProbeRoute{vault: pin.Vault, path: path, acl: child + "/" + path, sudo: sudo}
	}
	routes := []databaseDataProbeRoute{
		{vault: parentVault, path: namespacePath, acl: namespacePath, sudo: true},
		childRoute("sys/mounts/"+pin.Vault.KVMount, true),
		childRoute("sys/mounts/auth/"+mount, true),
		childRoute(catalog+"/"+role, false),
		childRoute("sys/policies/acl/"+role, false),
		childRoute("identity/entity/id/"+native.EntityID, false),
	}
	if kubernetes {
		routes = append(routes, childRoute("auth/"+mount+"/config", false))
	}
	return routes, nil
}

func (route databaseDataProbeRoute) roleName(pin dborderowner.OpenBaoDatabaseDataFencePin) string {
	entry := pin.Enrollment
	parts := []string{"iori/database/openbao/data-probe-role/v1", pin.Vault.Namespace, entry.Enrollment.NamespaceID,
		entry.Enrollment.MountAccessor, entry.AuthMountAccessor, entry.EntityID, pin.Role, route.acl}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return databaseDataProbeRolePrefix + hex.EncodeToString(digest[:16])
}

func databaseDataProbeRoles(pin dborderowner.OpenBaoDatabaseDataFencePin) ([]DatabaseEnrollmentKubernetesRole, error) {
	routes, err := databaseDataProbeRoutes(pin)
	if err != nil {
		return nil, err
	}
	roles := make([]DatabaseEnrollmentKubernetesRole, 0, len(routes))
	auth := databaseDataProbeAuth()
	for _, route := range routes {
		name := route.roleName(pin)
		permissions := databaseEnrollmentRead()
		if route.sudo {
			permissions = databaseEnrollmentRead("sudo")
		}
		role, err := auth.newRole(name, 1, route.acl, permissions)
		if err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}

	return roles, nil
}

func (auth databaseProbeAuth) newRole(name string, uses int, path string, permissions databaseEnrollmentACL) (DatabaseEnrollmentKubernetesRole, error) {
	var none DatabaseEnrollmentKubernetesRole
	acl, err := json.Marshal(map[string]any{"path": map[string]databaseEnrollmentACL{path: permissions}})
	if err != nil {
		return none, err
	}
	policy, err := json.Marshal(map[string]any{"policy": string(acl), "cas": "-1", "cas_required": true})
	if err != nil {
		return none, err
	}
	role, err := json.Marshal(auth.parameters(name, uses))
	if err != nil {
		return none, err
	}
	return DatabaseEnrollmentKubernetesRole{Name: name, Audience: auth.audience,
		RolePath: databaseEnrollmentAuthPrefix + "/role/" + name, RoleBody: role,
		PolicyPath: databaseEnrollmentPolicyPrefix + name, PolicyBody: policy,
	}, nil
}

func (auth databaseProbeAuth) parameters(name string, uses int) map[string]string {
	ttl := databaseDataProbeTokenTTL.String()
	return map[string]string{
		"bound_service_account_names": auth.identity.ServiceAccount, "bound_service_account_namespaces": auth.identity.Namespace,
		"audience": auth.audience, "alias_name_source": FoundationTokenAliasSource, "token_policies": name,
		"token_no_default_policy": "true", "token_type": "service", "token_num_uses": strconv.Itoa(uses),
		"token_ttl": ttl, "token_max_ttl": ttl, "token_explicit_max_ttl": ttl,
	}
}

func (auth databaseProbeAuth) matchesRole(data map[string]any, role DatabaseEnrollmentKubernetesRole, uses int) bool {
	return matchesDatabaseProbeServiceRole(data, role, auth.audience, uses, auth.identity, databaseDataProbeTokenTTL)
}

func matchesDatabaseProbeServiceRole(data map[string]any, role DatabaseEnrollmentKubernetesRole, audience string, uses int,
	actor FoundationRole, duration time.Duration,
) bool {
	ttl := json.Number(strconv.FormatInt(int64(duration/time.Second), 10))
	return role.Audience == audience &&
		baoAuditSingleton(data["bound_service_account_names"], actor.ServiceAccount) &&
		baoAuditSingleton(data["bound_service_account_namespaces"], actor.Namespace) &&
		data["bound_service_account_namespace_selector"] == "" && data["audience"] == audience &&
		data["alias_name_source"] == FoundationTokenAliasSource && baoAuditSingleton(data["token_policies"], role.Name) &&
		(data["policies"] == nil || baoAuditSingleton(data["policies"], role.Name) || databaseDataEmptyArray(data["policies"])) &&
		data["token_no_default_policy"] == true && data["token_type"] == "service" &&
		data["token_ttl"] == ttl && data["token_max_ttl"] == ttl && data["token_explicit_max_ttl"] == ttl &&
		data["token_num_uses"] == json.Number(strconv.Itoa(uses)) && data["token_period"] == json.Number("0") &&
		databaseDataEmptyArray(data["token_bound_cidrs"]) && data["token_strictly_bind_ip"] == false
}

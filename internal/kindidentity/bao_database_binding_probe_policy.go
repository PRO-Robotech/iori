// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	// DatabaseBindingProbeAudience is the sole audience of the infrastructure
	// controller's projected JWT for metadata readback and subkeys issuance.
	DatabaseBindingProbeAudience = "iori://kind/iori-database-binding-probe"

	databaseBindingMetadataTTL     = dborderowner.OpenBaoScopedBindingMetadataTokenTTL
	databaseBindingPolicyVersion   = 1
	databaseBindingReadRolePrefix  = "iori-db-bindprobe-r-"
	databaseBindingIssueRolePrefix = "iori-db-bindprobe-i-"
	databaseBindingTokenRolePath   = "auth/token/roles/"
	databaseBindingPolicyPath      = "sys/policies/acl/"
	databaseBindingTokenCreatePath = "auth/token/create/"
)

var (
	databaseBindingReadRoleName  = regexp.MustCompile("^" + databaseBindingReadRolePrefix + "[0-9a-f]{32}$")
	databaseBindingIssueRoleName = regexp.MustCompile("^" + databaseBindingIssueRolePrefix + "[0-9a-f]{32}$")
)

type databaseBindingProbePlan struct {
	pin              dborderowner.OpenBaoBindingFenceRequest
	namespace, mount databaseDataProbeRoute
	role, policy     databaseDataProbeRoute
	issue            databaseDataProbeRoute
}

func databaseBindingProbeAuth() databaseProbeAuth {
	return databaseInfrastructureProbeAuth(DatabaseBindingProbeAudience)
}

func (p databaseBindingProbePlan) readRoutes() [4]databaseDataProbeRoute {
	return [4]databaseDataProbeRoute{p.namespace, p.mount, p.role, p.policy}
}

func planDatabaseBindingProbes(scope dborderowner.Scope, vault vaultkv.Endpoint, pathPrefix string, serverSPKI [sha256.Size]byte,
	pin dborderowner.OpenBaoBindingFenceRequest,
) (databaseBindingProbePlan, error) {
	var none databaseBindingProbePlan
	entry := pin.Enrollment.Enrollment
	native := databaseidentity.OpenBaoEnrollment{Generation: pin.Generation, NamespaceID: pin.NamespaceID, MountAccessor: pin.MountAccessor}
	path := vault.KVMount + "/data/"
	prefix, underMount := strings.CutPrefix(pathPrefix, path)
	source, underPrefix := strings.CutPrefix(entry.Read.Path, vault.KVMount+"/subkeys/"+prefix+"/")
	data := workloaddelivery.Reference{Path: pathPrefix + "/" + source, Version: entry.Read.Version}
	name, err := dborderowner.OpenBaoDatabaseMetadataRoleName(scope, pin.Generation, source)
	if err != nil || !underMount || prefix == "" || !underPrefix || entry.Read.Version != "1" || !data.Valid() ||
		!databaseDataProbeVaultMatchesScope(vault, scope) || entry.Read.Scope != scope || entry.Read.Vault != vault ||
		!native.Valid() || pin.ServerSPKISHA256 != serverSPKI || serverSPKI == ([sha256.Size]byte{}) || entry.Role != name || entry.Policy != name ||
		pin.Enrollment.PolicyVersion != databaseBindingPolicyVersion || !pin.Enrollment.PolicyExpiresAt.IsZero() ||
		pin.Enrollment.TokenExplicitMaxTTL != databaseBindingMetadataTTL {
		return none, dborderowner.ErrInvalid
	}

	parent, child, _ := strings.Cut(vault.Namespace, "/")
	parentVault := vault
	parentVault.Namespace = parent
	childRoute := func(path string, sudo bool) databaseDataProbeRoute {
		return databaseDataProbeRoute{vault: vault, path: path, acl: child + "/" + path, sudo: sudo}
	}
	namespace := "sys/namespaces/" + child
	pin.Challenge = [sha256.Size]byte{}
	pin.Enrollment.PolicyExpiresAt = pin.Enrollment.PolicyExpiresAt.UTC()
	return databaseBindingProbePlan{
		pin:       pin,
		namespace: databaseDataProbeRoute{vault: parentVault, path: namespace, acl: namespace, sudo: true},
		mount:     childRoute("sys/mounts/"+vault.KVMount, true),
		role:      childRoute(databaseBindingTokenRolePath+entry.Role, false),
		policy:    childRoute(databaseBindingPolicyPath+entry.Policy, false),
		issue:     childRoute(databaseBindingTokenCreatePath+entry.Role, true),
	}, nil
}

func (p databaseBindingProbePlan) probeRoleName(prefix string, route databaseDataProbeRoute) string {
	pin := p.pin
	entry := pin.Enrollment.Enrollment
	input := strings.Join([]string{"iori/database/openbao/metadata-probe-role/v1", pin.Generation,
		pin.NamespaceID, pin.MountAccessor, entry.Read.Vault.Namespace, entry.Role, route.acl}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return prefix + hex.EncodeToString(digest[:16])
}

func (p databaseBindingProbePlan) roles() ([]DatabaseEnrollmentKubernetesRole, error) {
	roles := make([]DatabaseEnrollmentKubernetesRole, 0, len(p.readRoutes())+1)
	auth := databaseBindingProbeAuth()
	for _, route := range p.readRoutes() {
		permissions := databaseEnrollmentRead()
		if route.sudo {
			permissions = databaseEnrollmentRead("sudo")
		}
		role, err := auth.newRole(p.probeRoleName(databaseBindingReadRolePrefix, route), 1, route.acl, permissions)
		if err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	// Parent-namespace credentials need sudo on this one native path. Exact
	// required parameters keep the child on the enrolled subkeys policy,
	// with no default policy, entity override, renewal or extra uses.
	permissions := databaseEnrollmentWrite(map[string][]any{
		"policies": {p.pin.Enrollment.Enrollment.Policy},
		"ttl":      {"1s", "2s", "3s", "4s", "5s"}, "type": {"service"},
		"num_uses": {"1"}, "renewable": {"false"}, "no_default_policy": {"true"},
	})
	permissions.Capabilities = []string{"update", "sudo"}
	permissions.Denied = map[string][]any{
		"renewable": {true, "true"}, "no_default_policy": {false, "false"},
	}
	role, err := auth.newRole(p.probeRoleName(databaseBindingIssueRolePrefix, p.issue), 0, p.issue.acl, permissions)
	if err != nil {
		return nil, err
	}
	return append(roles, role), nil
}

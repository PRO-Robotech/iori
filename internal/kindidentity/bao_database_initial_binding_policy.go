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

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	databaseInitialBindingIssuePrefix   = "iori-db-initial-issue-"
	databaseInitialBindingLookupPrefix  = "iori-db-initial-lookup-"
	databaseInitialBindingLookupPath    = "auth/token/lookup-accessor"
	databaseInitialBindingPolicyVersion = 1
)

var (
	databaseInitialBindingIssueName  = regexp.MustCompile("^" + databaseInitialBindingIssuePrefix + "[0-9a-f]{32}$")
	databaseInitialBindingLookupName = regexp.MustCompile("^" + databaseInitialBindingLookupPrefix + "[0-9a-f]{32}$")
)

type databaseInitialBindingRoute struct {
	route databaseDataProbeRoute
	role  DatabaseEnrollmentKubernetesRole
}

type databaseInitialBindingPlan struct {
	enrollment DatabaseInitialBindingEnrollment
	name       string
	roleBody   map[string]any
	policy     string
	delegation DatabaseEnrollmentDelegation
	reads      [4]databaseInitialBindingRoute
	issue      databaseInitialBindingRoute
	lookup     databaseInitialBindingRoute
}

func planDatabaseInitialBinding(origin, prefix string, entry DatabaseInitialBindingEnrollment) (databaseInitialBindingPlan, error) {
	var none databaseInitialBindingPlan
	scope, key := entry.Order.Key.Scope, entry.Order.Key
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, entry.OpenBao.Generation)
	a := scope.Address
	source := databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
	controller, isController := strings.CutPrefix(entry.Order.ControllerSubjectID, "service_account:")
	if err != nil || !dborderbridge.ValidNativePublicationScope(scope) || !databaseidentity.ValidRequestID(key.RequestID) ||
		entry.Order.Class != spec.DatabaseClassPostgresSmall || !jwsv1.ValidJTI(entry.Order.AttemptID) || !jwsv1.ValidJTI(entry.Order.DecisionID) ||
		!isController || !jwsv1.ValidID(controller) || entry.Order.AcceptedAt.IsZero() || entry.Order.AssignmentGeneration <= 0 || entry.Order.SpecRevision <= 0 ||
		!workloaddelivery.ValidMaterialDigest(entry.Order.SpecDigest) || !workloaddelivery.ValidMaterialDigest(entry.Order.ProtectedTargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(entry.Order.EvidenceDigest) || !entry.OpenBao.Valid() ||
		entry.Vault.Origin != origin || !databaseDataProbeVaultMatchesScope(entry.Vault, scope) ||
		!strings.HasPrefix(prefix, databaseBindingMount+"/data/") || prefix == databaseBindingMount+"/data/" ||
		entry.Binding.SourceID != source || entry.Binding.LogicalVersion != "initial" || entry.Binding.Reference.Version != "1" ||
		entry.Binding.Reference.Path != prefix+"/"+source || !entry.Binding.Reference.Valid() {
		return none, dborderowner.ErrInvalid
	}
	name, err := names.OrderName(source)
	if err != nil {
		return none, err
	}
	policy, err := databaseEnrollmentPolicyDocument(databaseEnrollmentRole{paths: map[string]any{
		entry.Binding.Reference.Path: map[string]any{"capabilities": []string{"create"}},
	}})
	if err != nil {
		return none, err
	}
	role := map[string]any{
		"allowed_policies": name, "disallowed_policies": "default", "orphan": true, "renewable": false,
		"token_type": "service", "token_no_default_policy": true, "token_num_uses": "1",
	}
	plan := databaseInitialBindingPlan{enrollment: entry, name: name, policy: string(policy), roleBody: role}
	if err := plan.buildRoles(); err != nil {
		return none, err
	}
	return plan, nil
}

func (p *databaseInitialBindingPlan) buildRoles() error {
	entry := p.enrollment
	parent, child, _ := strings.Cut(entry.Vault.Namespace, "/")
	parentVault := entry.Vault
	parentVault.Namespace = parent
	childRoute := func(path string, sudo bool) databaseDataProbeRoute {
		return databaseDataProbeRoute{vault: entry.Vault, path: path, acl: child + "/" + path, sudo: sudo}
	}
	namespace := "sys/namespaces/" + child
	read := [...]databaseDataProbeRoute{
		{vault: parentVault, path: namespace, acl: namespace, sudo: true},
		childRoute("sys/mounts/"+entry.Vault.KVMount, true),
		childRoute(databaseBindingTokenRolePath+p.name, false),
		childRoute(databaseBindingPolicyPath+p.name, false),
	}
	paths := make(map[string]databaseEnrollmentACL, len(read))
	for index, route := range read {
		permission := databaseEnrollmentRead()
		if route.sudo {
			permission = databaseEnrollmentRead("sudo")
		}
		paths[route.acl] = permission
		name := databaseEnrollmentObserverPrefix + p.roleSuffix("read", route.acl)
		role, err := newDatabaseEnrollmentObserverRole(name, map[string]databaseEnrollmentACL{route.acl: permission})
		if err != nil {
			return err
		}
		p.reads[index] = databaseInitialBindingRoute{route: route, role: role}
	}
	roleValues := make(map[string][]any, len(p.roleBody))
	for field, value := range p.roleBody {
		roleValues[field] = []any{value}
	}
	if err := p.buildDelegation(paths, roleValues); err != nil {
		return err
	}
	issue := childRoute(databaseBindingTokenCreatePath+p.name, true)
	seconds := make([]any, 0, 30)
	for second := 1; second <= 30; second++ {
		seconds = append(seconds, strconv.Itoa(second)+"s")
	}
	// OpenBao checks these scalar parameters before the token backend
	// coerces the values. The native role separately restricts the child.
	issuePermission := databaseEnrollmentWrite(map[string][]any{
		"policies": {p.name}, "ttl": seconds, "explicit_max_ttl": seconds, "type": {"service"},
		"num_uses": {"1"}, "renewable": {"false"}, "no_default_policy": {"true"},
	})
	issuePermission.Capabilities = []string{"update", "sudo"}
	issueRole, err := newDatabaseInitialBindingUseRole(databaseInitialBindingIssuePrefix+p.roleSuffix("issue", issue.acl), issue.acl, issuePermission, 0)
	if err != nil {
		return err
	}
	p.issue = databaseInitialBindingRoute{route: issue, role: issueRole}

	lookup := childRoute(databaseInitialBindingLookupPath, false)
	lookupPermission := databaseEnrollmentWrite(map[string][]any{"accessor": {}})
	lookupPermission.Capabilities = []string{"update"}
	lookupRole, err := newDatabaseInitialBindingUseRole(databaseInitialBindingLookupPrefix+p.roleSuffix("lookup", lookup.acl), lookup.acl, lookupPermission, 1)
	if err != nil {
		return err
	}
	p.lookup = databaseInitialBindingRoute{route: lookup, role: lookupRole}
	return nil
}

func (p *databaseInitialBindingPlan) buildDelegation(read map[string]databaseEnrollmentACL, roleValues map[string][]any) error {
	parent := dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	base := strings.TrimPrefix(p.enrollment.Vault.Namespace, parent) + "/"
	prefix := databaseEnrollmentRoleNamePrefix + p.roleSuffix("reconcile", p.name)
	reader, err := newDatabaseEnrollmentKubernetesRole(prefix+"-r", read)
	if err != nil {
		return err
	}
	writer, err := newDatabaseEnrollmentKubernetesRole(prefix+"-w", map[string]databaseEnrollmentACL{
		base + databaseBindingTokenRolePath + p.name: databaseEnrollmentWrite(roleValues),
		base + databaseBindingPolicyPath + p.name:    databaseEnrollmentWrite(map[string][]any{"policy": {p.policy}, "cas": {"-1"}, "cas_required": {true}}),
	})
	if err != nil {
		return err
	}
	p.delegation = DatabaseEnrollmentDelegation{Reader: reader, Writer: writer}
	return nil
}

func (p databaseInitialBindingPlan) roleSuffix(purpose, path string) string {
	entry := p.enrollment
	input := strings.Join([]string{"iori/database/openbao/initial-binding-role/v1", purpose, entry.Vault.Namespace, entry.OpenBao.Generation,
		entry.OpenBao.NamespaceID, entry.OpenBao.MountAccessor, p.name, path}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return hex.EncodeToString(digest[:16])
}

func newDatabaseInitialBindingUseRole(name, path string, permission databaseEnrollmentACL, uses int) (DatabaseEnrollmentKubernetesRole, error) {
	role, err := newDatabaseEnrollmentKubernetesRole(name, map[string]databaseEnrollmentACL{path: permission})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, err
	}
	role.Audience = DatabaseEnrollmentObserverAudience
	role.RoleBody, err = json.Marshal(databaseInitialBindingUseParameters(name, uses))
	return role, err
}

func databaseInitialBindingUseParameters(name string, uses int) map[string]string {
	body := databaseEnrollmentObserverParameters(name)
	body["token_type"] = "service"
	body["token_num_uses"] = strconv.Itoa(uses)
	body["token_explicit_max_ttl"] = databaseOfferReaderTTL.String()
	return body
}

func matchesDatabaseInitialBindingUseRole(data map[string]any, role DatabaseEnrollmentKubernetesRole, uses int) bool {
	return matchesDatabaseProbeServiceRole(data, role, DatabaseEnrollmentObserverAudience, uses, databaseOfferReaderIdentity(), databaseOfferReaderTTL)
}

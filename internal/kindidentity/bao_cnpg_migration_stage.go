// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	CNPGMigrationStageVaultNamespace = dbordereffect.DatabaseEnrollmentParentNamespace + "/migration"
	CNPGMigrationStageIssuerRole     = "iori-db-migration-stage-issuer"
	CNPGMigrationStageIssuerAudience = "iori://kind/" + CNPGMigrationStageIssuerRole
	CNPGMigrationStageReaderRole     = "iori-db-migration-stage-reader"
	CNPGMigrationStageReaderAudience = "iori://kind/" + CNPGMigrationStageReaderRole

	cnpgMigrationStageAuthMount  = "k8s-migration"
	cnpgMigrationStageAuthPrefix = dbordereffect.DatabaseEnrollmentParentNamespace + "/auth/" + cnpgMigrationStageAuthMount
	cnpgMigrationStageLoginTTL   = min(30*time.Second, databaseOfferReaderTTL)
)

func cnpgMigrationStageActor(name string) FoundationRole {
	actor := FoundationAuditor()
	actor.Name = name
	return actor
}

// PlanCNPGMigrationStageIssuer gives the trusted installation authority the
// exact platform controller role for the dedicated migration namespace.
func PlanCNPGMigrationStageIssuer() (DatabaseEnrollmentKubernetesRole, error) {
	const stage = "migration/"
	const suffix = dbordereffect.CNPGMigrationStageRolePrefix + "*"
	policy := map[string]databaseEnrollmentACL{
		stage + "sys/policies/acl/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"policy": {}, "cas": {"-1"}, "cas_required": {true},
		}),
		stage + "auth/token/roles/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"allowed_policies": {suffix}, "disallowed_policies": {"default"}, "orphan": {true}, "renewable": {false},
			"token_type": {"service"}, "token_no_default_policy": {true}, "token_num_uses": {"1"}, "token_explicit_max_ttl": {"5s"},
		}),
		stage + "auth/token/create/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"policies": {suffix}, "ttl": {"1s", "2s", "3s", "4s", "5s"}, "explicit_max_ttl": {"1s", "2s", "3s", "4s", "5s"},
			"type": {"service"}, "num_uses": {"1"}, "renewable": {"false"}, "no_default_policy": {"true"},
		}, "sudo"),
	}
	return planCNPGMigrationStageLogin(CNPGMigrationStageIssuerRole, policy)
}

// PlanCNPGMigrationStageReader grants readback only inside the migration
// namespace. An ACL's write parameters apply to reads on the same path.
func PlanCNPGMigrationStageReader() (DatabaseEnrollmentKubernetesRole, error) {
	const suffix = dbordereffect.CNPGMigrationStageRolePrefix + "*"
	return planCNPGMigrationStageLogin(CNPGMigrationStageReaderRole, map[string]databaseEnrollmentACL{
		"migration/sys/policies/acl/" + suffix: databaseEnrollmentRead(),
		"migration/auth/token/roles/" + suffix: databaseEnrollmentRead(),
	})
}

func planCNPGMigrationStageLogin(roleName string, policy map[string]databaseEnrollmentACL) (DatabaseEnrollmentKubernetesRole, error) {
	role := cnpgMigrationStageActor(roleName)
	parameters := databaseEnrollmentKubernetesParameters(role.Name, role.Audience())
	ttl := cnpgMigrationStageLoginTTL.String()
	parameters["token_ttl"], parameters["token_max_ttl"], parameters["token_explicit_max_ttl"] = ttl, ttl, ttl
	parameters["token_type"], parameters["token_num_uses"] = "service", "0"
	roleBody, err := json.Marshal(parameters)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, dborderowner.ErrUnavailable
	}
	document, err := json.Marshal(map[string]any{"path": policy})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, dborderowner.ErrUnavailable
	}
	policyBody, err := json.Marshal(map[string]any{"policy": string(document), "cas": "-1", "cas_required": true})
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, dborderowner.ErrUnavailable
	}
	return DatabaseEnrollmentKubernetesRole{Name: role.Name, Audience: role.Audience(),
		RolePath: cnpgMigrationStageAuthPrefix + "/role/" + role.Name, RoleBody: roleBody,
		PolicyPath: databaseEnrollmentPolicyPrefix + role.Name, PolicyBody: policyBody}, nil
}

// CNPGMigrationStagePlatformLogin runs only in openbao-platform-controller.
// The controller uses projected Kubernetes tokens pinned to its Pod, plus
// the installed OpenBao server identity. It authenticates without a stored key.
type CNPGMigrationStagePlatformLogin struct {
	InstallationID   string
	Projection       DatabaseOfferReadConfig
	ReadTokenFile    string
	HolderWriteToken string
	HolderReadToken  string
	ServerSPKISHA256 [sha256.Size]byte
}

func (c CNPGMigrationStagePlatformLogin) Credential(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim, method, path string,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	var empty dbordereffect.OpenBaoBindingNativeRequestCredential
	name, _, err := dbordereffect.CNPGMigrationStagePolicy(claim)
	if err != nil || !jwsv1.ValidID(c.InstallationID) ||
		claim.Record.Request.Key.Database.Order.Key.Scope.InstallationID != c.InstallationID ||
		claim.Namespace != CNPGMigrationStageVaultNamespace || (!migrationStageControlPath(name, method, path) &&
		!migrationHolderControlPath(claim, method, path)) ||
		c.Projection.OpenBaoOrigin != platformLoginOrigin || c.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!databaseOfferMaterialPaths(c.Projection.OpenBaoCAFile, c.Projection.KubernetesTokenFile, c.Projection.OfferTokenFile) {
		return empty, dborderowner.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, databaseOfferReaderTTL)
	defer cancel()
	projection := c.Projection
	actor := cnpgMigrationStageActor(CNPGMigrationStageIssuerRole)
	mount := cnpgMigrationStageAuthPrefix
	if method == http.MethodGet {
		actor = cnpgMigrationStageActor(CNPGMigrationStageReaderRole)
		projection.OfferTokenFile = c.ReadTokenFile
	}
	if migrationHolderControlPath(claim, method, path) {
		mount = cnpgMigrationHolderMgmtPrefix
		if method == http.MethodGet {
			actor = cnpgMigrationStageActor(CNPGMigrationHolderReaderRole)
			projection.OfferTokenFile = c.HolderReadToken
		} else {
			actor = cnpgMigrationStageActor(CNPGMigrationHolderWriterRole)
			projection.OfferTokenFile = c.HolderWriteToken
		}
		if !databaseOfferMaterialPaths(c.ReadTokenFile, c.Projection.OfferTokenFile, c.HolderReadToken, c.HolderWriteToken) {
			return empty, dborderowner.ErrDenied
		}
	}
	if !databaseOfferMaterialPaths(projection.OpenBaoCAFile, projection.KubernetesTokenFile, projection.OfferTokenFile) ||
		c.ReadTokenFile == c.Projection.OfferTokenFile {
		return empty, dborderowner.ErrDenied
	}
	jwt, uid, projectedUntil, err := projection.projectedReaderFor(ctx, actor.Audience(), actor)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ca, err := readProjected(c.Projection.OpenBaoCAFile)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(c.Projection.OpenBaoOrigin, ca)
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(c.ServerSPKISHA256)
	loginCtx, finish := context.WithDeadline(ctx, projectedUntil)
	defer finish()
	token, until, err := bao.loginDatabaseEnrollmentService(loginCtx, mount, jwt, uid, actor, 0)
	until = earlierDatabaseEnrollmentDeadline(until, projectedUntil)
	if err != nil || loginCtx.Err() != nil || !time.Now().Before(until) {
		return empty, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Namespace: claim.Namespace, Path: path, ExpiresAt: until.UTC()}, nil
}

func migrationStageControlPath(name, method, path string) bool {
	switch path {
	case "sys/policies/acl/" + name, "auth/token/roles/" + name:
		return method == http.MethodGet || method == http.MethodPost
	case "auth/token/create/" + name:
		return method == http.MethodPost
	default:
		return false
	}
}

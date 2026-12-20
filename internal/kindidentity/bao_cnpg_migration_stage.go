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
)

func cnpgMigrationStageActor() FoundationRole {
	actor := FoundationAuditor()
	actor.Name = CNPGMigrationStageIssuerRole
	return actor
}

// PlanCNPGMigrationStageIssuer gives the trusted installation authority the
// exact platform controller role for the dedicated migration namespace.
func PlanCNPGMigrationStageIssuer() (DatabaseEnrollmentKubernetesRole, error) {
	const stage = "migration/"
	const suffix = dbordereffect.CNPGMigrationStageRolePrefix + "*"
	role := cnpgMigrationStageActor()
	parameters := databaseEnrollmentKubernetesParameters(role.Name, role.Audience())
	ttl := min(30*time.Second, databaseOfferReaderTTL).String()
	parameters["token_ttl"], parameters["token_max_ttl"], parameters["token_explicit_max_ttl"] = ttl, ttl, ttl
	parameters["token_type"], parameters["token_num_uses"] = "service", "0"
	roleBody, err := json.Marshal(parameters)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, dborderowner.ErrUnavailable
	}
	policy := map[string]databaseEnrollmentACL{
		stage + "sys/policies/acl/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"policy": {}, "cas": {"-1"}, "cas_required": {true},
		}, "read"),
		stage + "auth/token/roles/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"allowed_policies": {suffix}, "disallowed_policies": {"default"}, "orphan": {true}, "renewable": {false},
			"token_type": {"service"}, "token_no_default_policy": {true}, "token_num_uses": {"1"}, "token_explicit_max_ttl": {"5s"},
		}, "read", "sudo"),
		stage + "auth/token/create/" + suffix: databaseEnrollmentWrite(map[string][]any{
			"policies": {suffix}, "ttl": {"1s", "2s", "3s", "4s", "5s"}, "explicit_max_ttl": {"1s", "2s", "3s", "4s", "5s"},
			"type": {"service"}, "num_uses": {"1"}, "renewable": {"false"}, "no_default_policy": {"true"},
		}, "sudo"),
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
		RolePath: databaseEnrollmentAuthPrefix + "/role/" + role.Name, RoleBody: roleBody,
		PolicyPath: databaseEnrollmentPolicyPrefix + role.Name, PolicyBody: policyBody}, nil
}

// CNPGMigrationStagePlatformLogin runs only in openbao-platform-controller.
// The controller uses two projected Kubernetes tokens pinned to its Pod, plus
// the installed OpenBao server identity. It authenticates without a stored key.
type CNPGMigrationStagePlatformLogin struct {
	InstallationID   string
	Projection       DatabaseOfferReadConfig
	ServerSPKISHA256 [sha256.Size]byte
}

func (c CNPGMigrationStagePlatformLogin) Credential(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim, method, path string,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	var empty dbordereffect.OpenBaoBindingNativeRequestCredential
	name, _, err := dbordereffect.CNPGMigrationStagePolicy(claim)
	if err != nil || !jwsv1.ValidID(c.InstallationID) ||
		claim.Record.Request.Key.Database.Order.Key.Scope.InstallationID != c.InstallationID ||
		claim.Namespace != CNPGMigrationStageVaultNamespace || !migrationStageControlPath(name, method, path) ||
		c.Projection.OpenBaoOrigin != platformLoginOrigin || c.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!databaseOfferMaterialPaths(c.Projection.OpenBaoCAFile, c.Projection.KubernetesTokenFile, c.Projection.OfferTokenFile) {
		return empty, dborderowner.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, databaseOfferReaderTTL)
	defer cancel()
	actor := cnpgMigrationStageActor()
	jwt, uid, projectedUntil, err := c.Projection.projectedReaderFor(ctx, actor.Audience(), actor)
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
	token, until, err := bao.loginDatabaseInitialBindingService(loginCtx, jwt, uid, actor, 0)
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

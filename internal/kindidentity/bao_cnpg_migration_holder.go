// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	CNPGMigrationHolderEnabledEnv = "IORI_NATIVE_MIGRATION_BROKER"
	CNPGMigrationHolderWriterRole = "iori-db-migration-holder-writer"
	CNPGMigrationHolderReaderRole = "iori-db-migration-holder-reader"
	CNPGMigrationHolderWriterAud  = "iori://kind/" + CNPGMigrationHolderWriterRole
	CNPGMigrationHolderReaderAud  = "iori://kind/" + CNPGMigrationHolderReaderRole
	cnpgMigrationHolderMgmtMount  = "k8s-migration-holder-management"
	cnpgMigrationHolderMgmtPrefix = dbordereffect.DatabaseEnrollmentParentNamespace + "/auth/" + cnpgMigrationHolderMgmtMount
)

// CNPGMigrationHolderLogin exchanges the capture Pod's projected identity
// directly with OpenBao for a single exact version-1 read.
type CNPGMigrationHolderLogin struct {
	Projection       DatabaseOfferReadConfig
	RecipientUID     string
	ServerSPKISHA256 [sha256.Size]byte
}

func (c CNPGMigrationHolderLogin) Issue(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim) (
	dbordereffect.CNPGMigrationStageGrant, error,
) {
	var empty dbordereffect.CNPGMigrationStageGrant
	if ctx == nil || ctx.Err() != nil || claim.Action != dbordereffect.CNPGMigrationStageRead ||
		claim.Namespace != CNPGMigrationStageVaultNamespace || claim.RecipientUID != c.RecipientUID || !jwsv1.ValidJTI(c.RecipientUID) ||
		c.Projection.OpenBaoOrigin != platformLoginOrigin || c.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!databaseOfferMaterialPaths(c.Projection.OpenBaoCAFile, c.Projection.KubernetesTokenFile, c.Projection.OfferTokenFile) {
		return empty, dborderowner.ErrDenied
	}
	path, err := dbordereffect.CNPGMigrationStageRecipientPath(claim.Record, claim.Action, c.RecipientUID)
	if err != nil || path != claim.Path {
		return empty, dborderowner.ErrDenied
	}
	role, err := dbordereffect.CNPGMigrationHolderRole(claim)
	if err != nil {
		return empty, err
	}
	actor := FoundationRole{Name: role, ServiceAccount: dbordereffect.CNPGMigrationHolderAccount, Namespace: dbordereffect.CNPGMigrationHolderNamespace}
	credential, uid, until, err := c.Projection.projectedReaderFor(ctx, dbordereffect.CNPGMigrationHolderAudience, actor)
	if err != nil || uid != c.RecipientUID {
		return empty, dborderowner.ErrDenied
	}
	until = earlierDatabaseEnrollmentDeadline(until, claim.Record.Request.ExpiresAt)
	if time.Until(until) < dbordereffect.CNPGMigrationHolderTokenTTL {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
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
	mount := CNPGMigrationStageVaultNamespace + "/auth/" + dbordereffect.CNPGMigrationHolderAuthMount
	token, expires, err := bao.loginDatabaseEnrollmentService(ctx, mount, credential, uid, actor, 1)
	if err != nil || ctx.Err() != nil || expires.After(until) || !time.Now().Before(expires) || time.Until(expires) > dbordereffect.CNPGMigrationHolderTokenTTL {
		return empty, dborderowner.ErrUnavailable
	}
	return dbordereffect.CNPGMigrationStageGrant{Claim: claim, Token: token, ExpiresAt: expires.UTC()}, nil
}

func migrationHolderControlPath(claim dbordereffect.CNPGMigrationStageClaim, method, path string) bool {
	if claim.Action != dbordereffect.CNPGMigrationStageInspect {
		return false
	}
	role, err := dbordereffect.CNPGMigrationHolderRole(claim)
	if err != nil {
		return false
	}
	switch path {
	case "sys/auth":
		return method == http.MethodGet
	case "sys/policies/acl/" + role, "auth/" + dbordereffect.CNPGMigrationHolderAuthMount + "/role/" + role:
		return method == http.MethodGet || method == http.MethodPost
	default:
		return false
	}
}

func planCNPGMigrationHolderControlRoles() ([]DatabaseEnrollmentKubernetesRole, error) {
	const prefix = "migration/"
	const role = dbordereffect.CNPGMigrationStageRolePrefix + "*"
	ttl := dbordereffect.CNPGMigrationHolderTokenTTL.String()
	policyPath, rolePath := prefix+"sys/policies/acl/"+role, prefix+"auth/"+dbordereffect.CNPGMigrationHolderAuthMount+"/role/"+role
	write, err := planCNPGMigrationStageLogin(CNPGMigrationHolderWriterRole, map[string]databaseEnrollmentACL{
		policyPath: databaseEnrollmentWrite(map[string][]any{"policy": {}, "cas": {"-1"}, "cas_required": {true}}),
		rolePath: databaseEnrollmentWrite(map[string][]any{
			"bound_service_account_names":      {dbordereffect.CNPGMigrationHolderAccount},
			"bound_service_account_namespaces": {dbordereffect.CNPGMigrationHolderNamespace},
			"alias_name_source":                {"serviceaccount_uid"}, "audience": {dbordereffect.CNPGMigrationHolderAudience},
			"token_policies": {role}, "token_type": {"service"}, "token_no_default_policy": {true}, "token_num_uses": {"1"},
			"token_ttl": {ttl}, "token_max_ttl": {ttl}, "token_explicit_max_ttl": {ttl},
		}),
	})
	if err != nil {
		return nil, err
	}
	read, err := planCNPGMigrationStageLogin(CNPGMigrationHolderReaderRole, map[string]databaseEnrollmentACL{
		prefix + "sys/auth": databaseEnrollmentRead("sudo"), policyPath: databaseEnrollmentRead(), rolePath: databaseEnrollmentRead(),
	})
	if err != nil {
		return nil, err
	}
	write.RolePath = cnpgMigrationHolderMgmtPrefix + "/role/" + write.Name
	read.RolePath = cnpgMigrationHolderMgmtPrefix + "/role/" + read.Name
	return []DatabaseEnrollmentKubernetesRole{write, read}, nil
}

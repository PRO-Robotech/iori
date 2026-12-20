// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	CNPGMigrationHolderAuthMount = "k8s-migration-holder"
	CNPGMigrationHolderAudience  = "iori://kind/cnpg-migration-holder"
	CNPGMigrationHolderNamespace = "prt-cnpg"
	CNPGMigrationHolderAccount   = "iori-cnpg-qualification-capture"
	CNPGMigrationHolderTokenTTL  = dborderowner.DatabaseProviderProbeLifetime
)

var cnpgMigrationHolderAccessor = regexp.MustCompile(`^auth_kubernetes_[a-f0-9]{8}$`)

func CNPGMigrationHolderRole(claim CNPGMigrationStageClaim) (string, error) {
	path, err := CNPGMigrationStageRecipientPath(claim.Record, CNPGMigrationStageRead, claim.RecipientUID)
	if err != nil || !jwsv1.ValidJTI(claim.RecipientUID) || !claim.Record.open() {
		return "", dborderowner.ErrDenied
	}
	digest := sha256.Sum256([]byte("iori/database/cnpg/holder-role/v1\x00" + claim.Namespace + "\x00" + path))
	return CNPGMigrationStageRolePrefix + hex.EncodeToString(digest[:16]), nil
}

// EnsureHolderRead only gives the exact installed receiver a single GET of
// native version 1. The native deletion deadline is verified before any
// Kubernetes auth role is created, including when recovering a staged value.
func (i *CNPGMigrationStageIssuer) EnsureHolderRead(ctx context.Context, record CNPGMigrationLeaseRecord, uid string) error {
	if i == nil || ctx == nil || ctx.Err() != nil || record.Phase != CNPGMigrationReserved {
		return dborderowner.ErrUnavailable
	}
	ctx, stop := context.WithDeadline(ctx, record.Request.ExpiresAt)
	defer stop()
	path, err := CNPGMigrationStageRecipientPath(record, CNPGMigrationStageInspect, uid)
	if err != nil {
		return err
	}
	claim := CNPGMigrationStageClaim{Record: record, Action: CNPGMigrationStageInspect, Namespace: i.config.Vault.Namespace,
		Path: path, RecipientUID: uid}
	name, err := CNPGMigrationHolderRole(claim)
	if err != nil {
		return err
	}
	dataPath, err := CNPGMigrationStageRecipientPath(record, CNPGMigrationStageRead, uid)
	if err != nil {
		return err
	}
	check := func() error {
		current, err := i.config.ReadLease(ctx, record.Request)
		if err != nil || ctx.Err() != nil {
			return migrationBrokerError(err)
		}
		if current != record || !current.open() {
			return dborderowner.ErrDenied
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	stage := &CNPGMigrationOpenBaoStage{vault: i.config.Vault, origin: i.origin, client: i.client, issue: i.Issue, recipientUID: uid}
	verifyExpiry := func() error {
		meta, err := stage.metadata(ctx, record)
		if err != nil {
			return err
		}
		version := meta.Versions["1"]
		if meta.CurrentVersion != 1 || len(meta.Versions) != 1 || !meta.CASRequired || meta.MaxVersions != 1 ||
			version.Destroyed == nil || *version.Destroyed || !validMigrationStageExpiry(version.DeletionTime, uid, record, time.Now()) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	if err := verifyExpiry(); err != nil {
		return err
	}
	auth, err := i.nativeRequest(ctx, claim, http.MethodGet, "sys/auth", nil)
	if err != nil {
		return err
	}
	authMap, _ := auth["data"].(map[string]any)
	mount, _ := authMap[CNPGMigrationHolderAuthMount+"/"].(map[string]any)
	if mount == nil {
		mount, _ = auth[CNPGMigrationHolderAuthMount+"/"].(map[string]any)
	}
	accessor, _ := mount["accessor"].(string)
	if mount["type"] != "kubernetes" || !cnpgMigrationHolderAccessor.MatchString(accessor) {
		return dborderowner.ErrDenied
	}
	template := strings.TrimSuffix(dataPath, uid) + "{{identity.entity.aliases." + accessor + ".name}}"
	policy := fmt.Sprintf(`path %q {
  capabilities = ["read"]
  required_parameters = ["version"]
  allowed_parameters = { "version" = ["1"] }
}
`, template)
	policyPath, rolePath := "sys/policies/acl/"+name, "auth/"+CNPGMigrationHolderAuthMount+"/role/"+name
	policyRequest := map[string]any{"policy": policy, "cas": "-1", "cas_required": true}
	ttl := CNPGMigrationHolderTokenTTL.String()
	seconds := json.Number(strconv.FormatInt(int64(CNPGMigrationHolderTokenTTL/time.Second), 10))
	roleRequest := map[string]any{
		"bound_service_account_names": CNPGMigrationHolderAccount, "bound_service_account_namespaces": CNPGMigrationHolderNamespace,
		"audience": CNPGMigrationHolderAudience, "alias_name_source": "serviceaccount_uid", "token_policies": name,
		"token_type": "service", "token_no_default_policy": true, "token_num_uses": "1",
		"token_ttl": ttl, "token_max_ttl": ttl, "token_explicit_max_ttl": ttl,
	}
	if err := i.ensureHolderRecord(ctx, claim, policyPath, policyRequest, func(data map[string]any) bool {
		return data["policy"] == policy && data["name"] == name && data["version"] == json.Number("1") && data["cas_required"] == true && data["expiration"] == nil &&
			data["allow_wildcards_in_identity_templates"] == false && data["allow_slashes_in_identity_templates"] == false
	}); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := verifyExpiry(); err != nil {
		return err
	}
	if err := i.ensureHolderRecord(ctx, claim, rolePath, roleRequest, func(data map[string]any) bool {
		return data["alias_name_source"] == "serviceaccount_uid" && data["audience"] == CNPGMigrationHolderAudience &&
			data["token_type"] == "service" && data["token_no_default_policy"] == true && data["token_num_uses"] == json.Number("1") &&
			data["token_ttl"] == seconds && data["token_max_ttl"] == seconds && data["token_explicit_max_ttl"] == seconds &&
			data["token_period"] == json.Number("0") && (data["bound_service_account_namespace_selector"] == nil || data["bound_service_account_namespace_selector"] == "") &&
			nativeOpenBaoEmptyPolicies(data["token_bound_cidrs"]) &&
			oneHolderValue(data["bound_service_account_names"], CNPGMigrationHolderAccount) &&
			oneHolderValue(data["bound_service_account_namespaces"], CNPGMigrationHolderNamespace) &&
			oneHolderValue(data["token_policies"], name)
	}); err != nil {
		return err
	}
	if err := verifyExpiry(); err != nil {
		return err
	}
	return check()
}

func (i *CNPGMigrationStageIssuer) ensureHolderRecord(ctx context.Context, claim CNPGMigrationStageClaim, path string,
	body map[string]any, matches func(map[string]any) bool,
) error {
	raw, err := i.nativeRequest(ctx, claim, http.MethodGet, path, nil)
	if errors.Is(err, dborderowner.ErrNotFound) {
		// The immutable readback also resolves an ambiguous write response.
		_, _ = i.nativeRequest(ctx, claim, http.MethodPost, path, body)
		raw, err = i.nativeRequest(ctx, claim, http.MethodGet, path, nil)
	}
	if err != nil {
		return err
	}
	data, _ := raw["data"].(map[string]any)
	if !matches(data) {
		return dborderowner.ErrDenied
	}
	return nil
}

func oneHolderValue(value any, expected string) bool {
	list, ok := value.([]any)
	return ok && len(list) == 1 && list[0] == expected
}

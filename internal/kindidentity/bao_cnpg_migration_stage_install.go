// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func (b baoClient) configureCNPGMigrationStage(ctx context.Context, token string, kubeConfig map[string]any) error {
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	client := databaseEnrollmentClient{baoClient: b}
	namespacePath := databaseEnrollmentNamespacePath(CNPGMigrationStageVaultNamespace)
	labels := map[string]string{"iori_purpose": "cnpg-migration-staging", "iori_version": "1"}
	matchNamespace := func(data map[string]any) bool {
		id, _ := data["id"].(string)
		metadata, _ := data["custom_metadata"].(map[string]any)
		return jwsv1.ValidID(id) && id != "root" && data["path"] == CNPGMigrationStageVaultNamespace+"/" &&
			data["locked"] == false && data["tainted"] == false && exactDatabaseMetadata(metadata, labels)
	}
	namespace, err := client.ensureDatabaseEnrollmentRecord(ctx, token, token, namespacePath, namespacePath,
		map[string]any{"custom_metadata": labels}, matchNamespace)
	if err != nil {
		return err
	}
	if err := client.installCNPGMigrationStagingKV(ctx, token); err != nil {
		return err
	}
	// This mount's role catalog is independent of database enrollment.
	if _, err := client.ensureDatabaseEnrollmentInventoryEntry(ctx, token, token, parent+"sys/auth",
		cnpgMigrationStageAuthMount+"/", parent+"sys/auth/"+cnpgMigrationStageAuthMount,
		map[string]any{"type": "kubernetes", "local": false}, func(data map[string]any) bool {
			return databaseEnrollmentMountAccessor(data, "kubernetes", "auth_kubernetes_") != ""
		}); err != nil {
		return err
	}
	config := cnpgMigrationStageAuthPrefix + "/config"
	if _, err := client.ensureDatabaseEnrollmentRecord(ctx, token, token, config, config, kubeConfig,
		func(data map[string]any) bool {
			_, reviewer := kubeConfig["token_reviewer_jwt"]
			return data["kubernetes_host"] == kubeConfig["kubernetes_host"] && data["kubernetes_ca_cert"] == kubeConfig["kubernetes_ca_cert"] &&
				data["disable_local_ca_jwt"] == kubeConfig["disable_local_ca_jwt"] && data["token_reviewer_jwt_set"] == reviewer
		}); err != nil {
		return err
	}
	writer, err := PlanCNPGMigrationStageIssuer()
	if err != nil {
		return err
	}
	reader, err := PlanCNPGMigrationStageReader()
	if err != nil {
		return err
	}
	if err := b.checkCNPGMigrationStageRoleNames(ctx, token); err != nil {
		return err
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{writer, reader} {
		if err := client.installCNPGMigrationStageRole(ctx, token, role); err != nil {
			return err
		}
	}
	current, err := b.readDatabaseEnrollmentRecord(ctx, token, namespacePath)
	if err != nil || !matchNamespace(current) || current["id"] != namespace["id"] {
		return errors.New("OpenBao migration staging namespace changed during installation")
	}
	return b.checkCNPGMigrationStageRoleNames(ctx, token)
}

func (b baoClient) configureCNPGMigrationHolder(ctx context.Context, token string, kubeConfig map[string]any) error {
	client := databaseEnrollmentClient{baoClient: b}
	for _, mount := range []struct{ ns, name string }{
		{dbordereffect.DatabaseEnrollmentParentNamespace, cnpgMigrationHolderMgmtMount},
		{CNPGMigrationStageVaultNamespace, dbordereffect.CNPGMigrationHolderAuthMount},
	} {
		auth := mount.ns + "/sys/auth"
		if _, err := client.ensureDatabaseEnrollmentInventoryEntry(ctx, token, token, auth, mount.name+"/", auth+"/"+mount.name,
			map[string]any{"type": "kubernetes", "local": false}, func(data map[string]any) bool {
				return databaseEnrollmentMountAccessor(data, "kubernetes", "auth_kubernetes_") != ""
			}); err != nil {
			return err
		}
		path := mount.ns + "/auth/" + mount.name + "/config"
		if _, err := client.ensureDatabaseEnrollmentRecord(ctx, token, token, path, path, kubeConfig,
			func(data map[string]any) bool {
				_, reviewer := kubeConfig["token_reviewer_jwt"]
				return data["kubernetes_host"] == kubeConfig["kubernetes_host"] && data["kubernetes_ca_cert"] == kubeConfig["kubernetes_ca_cert"] &&
					data["disable_local_ca_jwt"] == kubeConfig["disable_local_ca_jwt"] && data["token_reviewer_jwt_set"] == reviewer
			}); err != nil {
			return err
		}
	}
	roles, err := planCNPGMigrationHolderControlRoles()
	if err != nil {
		return err
	}
	for _, role := range roles {
		if err := client.installCNPGMigrationStageRole(ctx, token, role); err != nil {
			return err
		}
	}
	return nil
}

func (b databaseEnrollmentClient) installCNPGMigrationStagingKV(ctx context.Context, token string) error {
	const base = CNPGMigrationStageVaultNamespace + "/"
	const mount = dbordereffect.CNPGMigrationStagingMount
	_, err := b.ensureDatabaseEnrollmentInventoryEntry(ctx, token, token, base+"sys/mounts", mount+"/",
		base+"sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}},
		func(data map[string]any) bool {
			options, _ := data["options"].(map[string]any)
			return databaseEnrollmentMountAccessor(data, "kv", "kv_") != "" && options["version"] == "2"
		})
	if err != nil {
		return err
	}
	configPath := base + mount + "/config"
	config, err := b.readDatabaseEnrollmentRecord(ctx, token, configPath)
	if err != nil {
		return err
	}
	// OpenBao returns an unconfigured KV v2 mount with its native defaults.
	if config == nil || config["cas_required"] == false && config["max_versions"] == json.Number("0") && config["delete_version_after"] == "0s" {
		writeErr := b.write(ctx, configPath, token, []byte(`{"cas_required":true,"max_versions":1,"delete_version_after":"0s"}`))
		config, err = b.readDatabaseEnrollmentRecord(ctx, token, configPath)
		if err != nil || config == nil {
			return errors.Join(errors.New("could not confirm the migration staging KV configuration"), writeErr, err)
		}
	}
	if config["cas_required"] != true || config["max_versions"] != json.Number("1") || config["delete_version_after"] != "0s" {
		return errors.New("OpenBao migration staging KV differs from the exact configuration")
	}
	return nil
}

func (b databaseEnrollmentClient) installCNPGMigrationStageRole(ctx context.Context, token string, role DatabaseEnrollmentKubernetesRole) error {
	checkRole := func(data map[string]any) bool {
		return matchesDatabaseProbeServiceRole(data, role, role.Audience, 0, cnpgMigrationStageActor(role.Name), cnpgMigrationStageLoginTTL)
	}
	record, err := b.readDatabaseEnrollmentRecord(ctx, token, role.RolePath)
	if err != nil || record != nil && !checkRole(record) {
		return errors.Join(errors.New("OpenBao migration staging role differs from the exact identity"), err)
	}
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, token, token, role.PolicyPath, role.PolicyPath, role.PolicyBody, func(data map[string]any) bool {
		return matchesDatabaseEnrollmentPolicy(data, role) && data["version"] == json.Number("1") && data["expiration"] == nil &&
			data["allow_wildcards_in_identity_templates"] == false && data["allow_slashes_in_identity_templates"] == false
	}); err != nil {
		return err
	}
	_, err = b.ensureDatabaseEnrollmentRecord(ctx, token, token, role.RolePath, role.RolePath, role.RoleBody, checkRole)
	return err
}

func (b baoClient) checkCNPGMigrationStageRoleNames(ctx context.Context, token string) error {
	catalog, err := b.observeDatabaseEnrollment(ctx, "LIST", token, cnpgMigrationStageAuthPrefix+"/role", nil)
	if err != nil {
		return err
	}
	if catalog == nil {
		return nil
	}
	names, ok := catalog["keys"].([]any)
	if !ok || len(names) > 2 {
		return errors.New("OpenBao migration staging auth catalog has unexpected identities")
	}
	for _, name := range names {
		if name != CNPGMigrationStageReaderRole && name != CNPGMigrationStageIssuerRole {
			return errors.New("OpenBao migration staging auth catalog has an unexpected identity")
		}
	}
	return nil
}

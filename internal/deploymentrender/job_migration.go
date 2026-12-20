// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func migrationValueArgument(env, file string) string {
	return env + "=" + strconv.Itoa(workloaddelivery.MigrationFileVersion) + ":" + workloaddelivery.OutputDirectory + "/" + file
}

func jobMigrationBindingsMatch(plan *effectreadback.WorkloadPlan) bool {
	migration := plan.DirectDelivery.JobMigration
	if migration.IsZero() {
		return true
	}
	files, ok := plan.DeliveryBindings()
	if !ok || !migration.MatchesBindings(files) {
		return false
	}
	for _, item := range plan.Render {
		if item.EnvName == workloaddelivery.MigrationDatabaseURLEnv || item.EnvName == workloaddelivery.MigrationDatabaseCAEnv {
			return false
		}
	}
	return true
}

func hasMigrationLaunchArguments(args []string) bool {
	foundURL, foundCA := false, false
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		if args[i] != "--value-file" || i+1 == len(args) {
			continue
		}
		i++
		env, _, _ := strings.Cut(args[i], "=")
		switch env {
		case workloaddelivery.MigrationDatabaseURLEnv:
			if foundURL || args[i] != migrationValueArgument(env, workloaddelivery.MigrationDatabaseURLFile) {
				return false
			}
			foundURL = true
		case workloaddelivery.MigrationDatabaseCAEnv:
			if foundCA || args[i] != migrationValueArgument(env, workloaddelivery.MigrationDatabaseCAFile) {
				return false
			}
			foundCA = true
		}
	}
	return foundURL && foundCA
}

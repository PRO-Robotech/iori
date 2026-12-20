// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import "github.com/PRO-Robotech/iori/internal/jwsv1"

const (
	MigrationDatabaseURLEnv      = "MIGRATION_DATABASE_URL"
	MigrationDatabaseCAEnv       = "MIGRATION_DATABASE_CA"
	MigrationDatabaseURLFile     = "migration-database-url"
	MigrationDatabaseCAFile      = "migration-database-ca"
	MigrationFileVersion         = 1
	MaxJobMigrationApprovalBytes = 16 << 10
)

// JobMigrationSelection pins the exact human decision already accepted for the
// protected run. It travels in the sealed job profile and the launch material.
type JobMigrationSelection struct {
	DecisionID     string `json:"decisionId"`
	ApprovalDigest string `json:"approvalDigest"`
}

func (m JobMigrationSelection) Valid() bool {
	return jwsv1.ValidJTI(m.DecisionID) && ValidMaterialDigest(m.ApprovalDigest)
}

func (m JobMigrationSelection) IsZero() bool { return m == (JobMigrationSelection{}) }

// MatchesBindings reserves both output paths without adding a Vault reference.
func (m JobMigrationSelection) MatchesBindings(bindings []Binding) bool {
	if m.IsZero() {
		return true
	}
	if !m.Valid() || len(bindings) > maxBindings-2 {
		return false
	}
	for _, binding := range bindings {
		if binding.FileName == MigrationDatabaseURLFile || binding.FileName == MigrationDatabaseCAFile || binding.Kind == "database" {
			return false
		}
	}
	return true
}

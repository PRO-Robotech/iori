// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package postgresql exposes the immutable SQL bundled with the Iori chart.
package postgresql

import (
	"crypto/sha256"
	_ "embed"
	"strings"
)

//go:embed 20261220234000_job_migration_api_readback.sql
var lease string

//go:embed 20261220234100_job_migration_job_observations.sql
var observation string

//go:embed 20261220234200_job_migration_broker_work.sql
var broker string

// MigrationAccess describes one installed SECURITY INVOKER function and its
// read-only catalog expression. No SQL is loaded from the running database.
type MigrationAccess struct {
	Name, Argument, Predicate string
	BodySHA256                [sha256.Size]byte
}

// MigrationAccessContracts uses the exact predicates in the pinned DDL. The
// controller can evaluate them without USAGE on any private journal schema.
func MigrationAccessContracts() ([3]MigrationAccess, bool) {
	var contracts [3]MigrationAccess
	for i, item := range [...]struct{ name, argument, ddl string }{
		{"lease", "jsonb", lease},
		{"observation", "text", observation},
		{"broker", "numeric", broker},
	} {
		parts := strings.Split(item.ddl, "$access$")
		if len(parts) != 3 {
			return [3]MigrationAccess{}, false
		}
		_, sql, start := strings.Cut(parts[1], "-- begin catalog predicate\n")
		sql, _, end := strings.Cut(sql, "\n-- end catalog predicate")
		if !start || !end || strings.Contains(sql, ";") || !(strings.HasPrefix(sql, "SELECT ") || strings.HasPrefix(sql, "WITH ")) {
			return [3]MigrationAccess{}, false
		}
		contracts[i] = MigrationAccess{item.name, item.argument, sql, sha256.Sum256([]byte(parts[1]))}
	}
	return contracts, true
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/jackc/pgx/v5/pgconn"
)

// pgfault preserves the constraint name but omits the schema. Some application
// errors are meaningful only for a constraint owned by the Iori schema.
func schemaFault(err error) (pgfault.Fault, string) {
	var server *pgconn.PgError
	if !errors.As(err, &server) || server == nil {
		return pgfault.Fault{}, ""
	}
	return pgfault.Classify(server), server.SchemaName
}

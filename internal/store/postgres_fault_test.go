// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestCorelibFaultMappingPreservesSchemaAndConstraint(t *testing.T) {
	for _, test := range []struct {
		scope, code, constraint string
		classify                func(error) error
		want                    error
	}{
		{"vault", "23505", "vault_item_live_name", func(err error) error { return vaultWriteError("insert", err) }, ErrNameConflict},
		{"environment", "23514", "retirement_revision_changed", retirementError, ErrRetirementRevision},
		{"reservation", "23505", "applications_account_id_project_id_name_key", func(err error) error { return reservationInsertError("application", err) }, ErrNameConflict},
	} {
		t.Run(test.scope, func(t *testing.T) {
			for _, item := range []struct {
				schema, code, name string
				match              bool
			}{
				{"iori", test.code, test.constraint, true},
				{"other", test.code, test.constraint, false},
				{"", test.code, test.constraint, false},
				{"iori", "P0001", test.constraint, false},
				{"iori", test.code, "another_constraint", false},
			} {
				upstream := &pgconn.PgError{SchemaName: item.schema, Code: item.code, ConstraintName: item.name}
				err := test.classify(fmt.Errorf("wrapped: %w", upstream))
				if errors.Is(err, test.want) != item.match || (!item.match && !errors.Is(err, upstream)) {
					t.Fatalf("schema=%q code=%q constraint=%q: %v", item.schema, item.code, item.name, err)
				}
			}
		})
	}
	if !errors.Is(assignmentWriteError(fmt.Errorf("wrap: %w", &pgconn.PgError{
		Code: "23514", ConstraintName: "assignment_generation_cas",
	})), ErrAssignmentConflict) {
		t.Fatal("lost a wrapped assignment conflict")
	}
	if !errors.Is(reservationInsertError("application", &pgconn.PgError{
		Code: "23514", ConstraintName: "application_reservation_limit",
	}), ErrResourceLimit) {
		t.Fatal("lost the trigger's schema-independent reservation limit")
	}
}

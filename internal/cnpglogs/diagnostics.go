// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package cnpglogs defines the diagnostic fields that may leave the database
// collector. No part of the original PostgreSQL message is returned.
package cnpglogs

import (
	"maps"
	"slices"
)

const Severity = "ERROR"

var descriptions = map[string]string{
	"22001": "value exceeds column length",
	"22P02": "invalid text representation",
	"23502": "not-null constraint violation",
	"23503": "foreign key constraint violation",
	"23505": "unique constraint violation",
	"23514": "check constraint violation",
	"40001": "serialization failure",
	"40P01": "deadlock detected",
	"42601": "syntax error",
	"42703": "undefined column",
	"42P01": "undefined table",
	"55P03": "lock not available",
	"57014": "query canceled",
}

func SQLStates() []string { return slices.Sorted(maps.Keys(descriptions)) }

func Diagnostic(severity, state string) (string, bool) {
	description, ok := descriptions[state]
	if severity != Severity || !ok {
		return "", false
	}
	return severity + " " + state + " " + description, true
}

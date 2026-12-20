// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

// CheckDatabaseMigration verifies the current human grant for exactly the
// registered database source. The caller independently verifies authorization
// for the selected Job declaration and its live assignment.
func CheckDatabaseMigration(ctx context.Context, check DatabaseSubjectCheck, subjectID, sourceID string) (bool, error) {
	if ctx == nil || ctx.Err() != nil || check == nil {
		return false, ErrUnavailable
	}
	user, human := strings.CutPrefix(subjectID, "user:")
	if !human || !ids.IsValid(user, "usr") || !databaseidentity.ValidSourceID(sourceID) {
		return false, ErrDenied
	}
	allowed, err := check(ctx, subjectID, "iori_database:"+sourceID, "v_migratedatabase")
	if err != nil || ctx.Err() != nil {
		return false, ErrUnavailable
	}
	return allowed, nil
}

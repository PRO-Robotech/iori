// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

// ScopeQualificationLoginName derives the separate qualification login for
// an Environment's enrolled provider generation.
func ScopeQualificationLoginName(scope Scope, generation int64) (string, error) {
	writer, _, err := ScopeProviderLoginNames(scope, generation)
	if err != nil {
		return "", err
	}
	return "iori_dbo_q_" + strings.TrimPrefix(writer, "iori_dbo_w_"), nil
}

func matchesScopeQualificationLogin(pair ScopeEnrollment, login ScopeLogin) bool {
	name, err := ScopeQualificationLoginName(pair.Scope, pair.Generation)
	return err == nil && login.Name == name && login.OID != 0 && login.OID != pair.Writer.OID && login.OID != pair.Reader.OID
}

// ResolveScopeQualification reads the current qualification identity through
// the existing certificate-only directory and its WAL-confirmed lifecycle
// transaction. The returned login and parent share one enrollment snapshot.
func ResolveScopeQualification(ctx context.Context, db *pgxpool.Config, scope Scope, wal store.WALAuthority,
	confirm ScopeDirectoryConfirm,
) (ScopeEnrollment, ScopeLogin, error) {
	return resolveScopeDirectory(ctx, db, scope, wal, confirm, true)
}

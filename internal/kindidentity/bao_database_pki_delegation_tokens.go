// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	DatabaseDataPKIReaderTokenPath = "/var/run/iori/bao-database-pki-auth/reader-token"
	DatabaseDataPKIWriterTokenPath = "/var/run/iori/bao-database-pki-auth/writer-token"
)

// ForDatabaseDataPKI binds the root PKI sessions to the controller Pod's two
// audience-specific projections and the freshly confirmed publication.
func (s *BaoDatabaseEnrollmentTokenSource) ForDatabaseDataPKI(cfg BaoDatabaseDataPKIConfig, publication dborderowner.Publication) (
	func(context.Context, string, string) (string, error), error,
) {
	if s == nil || s.api.client == nil || cfg.Confirm == nil || cfg.Scope != publication.Key.Scope ||
		cfg.OpenBaoOrigin != publication.Vault.Origin || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return nil, errDatabaseDataPKI
	}
	plan, err := PlanBaoDatabaseDataPKI(publication, cfg.D5IssuerID, cfg.TLSCA, cfg.KubernetesAccessor)
	if err != nil {
		return nil, err
	}
	read, write := plan.Controller.Reader, plan.Controller.Writer
	return func(ctx context.Context, role, audience string) (string, error) {
		if ctx == nil || ctx.Err() != nil {
			return "", errDatabaseKubernetesAudience
		}
		var path string
		switch {
		case role == read.Name && audience == read.Audience:
			path = DatabaseDataPKIReaderTokenPath
		case role == write.Name && audience == write.Audience:
			path = DatabaseDataPKIWriterTokenPath
		default:
			return "", errDatabaseKubernetesAudience
		}
		fact, err := confirmDatabaseDataPKI(ctx, cfg, publication)
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithDeadline(ctx, fact.ValidUntil)
		defer cancel()
		token, _, err := s.readToken(ctx, path, audience)
		return token, err
	}, nil
}

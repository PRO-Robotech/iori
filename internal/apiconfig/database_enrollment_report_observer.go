// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"maps"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// OpenBaoDatabaseEnrollmentReportObserverConfig supplies an independent native
// reader and the installation's pre-provider assignment and WAL authority.
// TrustAnchors contains the pinned OpenBao platform root and D5 client issuer.
type OpenBaoDatabaseEnrollmentReportObserverConfig struct {
	InstallationID string
	OpenBao        dbordereffect.OpenBaoDatabaseEnrollmentReaderConfig
	TrustAnchors   map[string]string
	Confirm        kindidentity.BaoDatabaseEnrollmentConfirmationSource
}

// NewOpenBaoDatabaseEnrollmentReportObserver works before the native writer
// or its provisioner session exists. The native reader opens only exact
// administrative GET paths in the assigned Environment.
func NewOpenBaoDatabaseEnrollmentReportObserver(cfg OpenBaoDatabaseEnrollmentReportObserverConfig) (DatabaseEnrollmentReportObserver, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || len(cfg.TrustAnchors) == 0 || cfg.Confirm == nil {
		return nil, dborderowner.ErrInvalid
	}
	reader, err := dbordereffect.NewOpenBaoDatabaseEnrollmentReader(cfg.OpenBao)
	if err != nil {
		return nil, err
	}
	anchors := maps.Clone(cfg.TrustAnchors)
	return func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentReportReadback, error) {
		if scope.InstallationID != cfg.InstallationID || !dborderbridge.ValidNativePublicationScope(scope) || !jwsv1.ValidJTI(generation) {
			return DatabaseEnrollmentReportReadback{}, dborderowner.ErrDenied
		}
		return observeOpenBaoDatabaseEnrollment(ctx, scope, generation, cfg.Confirm,
			func(ctx context.Context, scope dborderowner.Scope, generation string) (kindidentity.BaoDatabaseEnrollmentVerifiedReadback, error) {
				native, err := reader.Read(ctx, scope, generation)
				if err != nil {
					return kindidentity.BaoDatabaseEnrollmentVerifiedReadback{}, err
				}
				return kindidentity.VerifyBaoDatabaseEnrollmentReadback(scope, generation, anchors, native)
			})
	}, nil
}

func observeOpenBaoDatabaseEnrollment(ctx context.Context, scope dborderowner.Scope, generation string,
	confirm kindidentity.BaoDatabaseEnrollmentConfirmationSource,
	read func(context.Context, dborderowner.Scope, string) (kindidentity.BaoDatabaseEnrollmentVerifiedReadback, error),
) (DatabaseEnrollmentReportReadback, error) {
	var none DatabaseEnrollmentReportReadback
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	started := time.Now()
	before, err := confirm(ctx, scope, generation)
	if err != nil || ctx.Err() != nil || !before.ValidEnrollment(scope, generation, started, time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, expire := context.WithDeadline(ctx, before.ValidUntil)
	defer expire()
	verified, err := read(ctx, scope, generation)
	if err != nil {
		return none, err
	}
	if verified.Receipt.Scope != scope || verified.Receipt.Generation != generation {
		return none, dborderowner.ErrDenied
	}
	ctx, stop := context.WithDeadline(ctx, verified.ValidUntil)
	defer stop()
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	currentStarted := time.Now()
	current, err := confirm(ctx, scope, generation)
	if err != nil || ctx.Err() != nil || !current.ValidEnrollment(scope, generation, currentStarted, time.Now()) ||
		databaseEnrollmentReportAuthorization(before) != databaseEnrollmentReportAuthorization(current) {
		return none, dborderowner.ErrUnavailable
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(current.ValidUntil) {
		current.ValidUntil = deadline.UTC()
	}
	if !time.Now().Before(current.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	return DatabaseEnrollmentReportReadback{Receipt: verified.Receipt, OpenBaoServerSPKISHA256: verified.OpenBaoServerSPKISHA256,
		IssuerSPKISHA256: verified.IssuerSPKISHA256, Assignment: current}, nil
}

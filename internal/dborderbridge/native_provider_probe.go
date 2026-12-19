// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
)

type NativeDatabaseProviderProbeConfig struct {
	CNPGProfile *CNPGQualificationProfileReader
	OpenBao     dbordereffect.OpenBaoProviderProbeAuthorities
}

// OpenNativeOwnerWithProviderProbe keeps the writer's existing credentials and
// pool on the write side. Only the read-only probe callback needs to be exposed
// to the owner serving database offers.
func OpenNativeOwnerWithProviderProbe(ctx context.Context, owner NativeOwnerConfig, config NativeDatabaseProviderProbeConfig,
) (*NativeOwner, dborderowner.DatabaseProviderProbe, error) {
	cnpg := owner.CNPG
	profile := config.CNPGProfile
	if profile == nil || profile.config.Namespace != cnpg.Writer.Namespace || profile.config.Origin != cnpg.Writer.Origin ||
		profile.config.ServerSPKISHA256 != cnpg.Writer.ServerSPKISHA256 {
		return nil, nil, dborderowner.ErrInvalid
	}
	checkCNPG, err := dbordereffect.NewCNPGProviderProbe(cnpg.Writer, cnpg.Guard, cnpg.Observer.WebhookName, cnpg.Plan.Profile, profile.Read)
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG database provider probe: %w", err)
	}
	bao := owner.OpenBao
	bao.Enrollment.EnvironmentScoped = owner.Registry.EnvironmentScoped
	checkBao, err := dbordereffect.NewOpenBaoProviderProbe(bao.Broker, bao.NativeIssuer, bao.Enrollment, config.OpenBao)
	if err != nil {
		return nil, nil, fmt.Errorf("OpenBao database provider probe: %w", err)
	}
	if owner.Registry.EnvironmentScoped {
		owner.OpenBao.Current.AttestSource = checkBao.AttestSource
	} else if config.OpenBao.DatabaseEnrollment != nil {
		names, err := dbordereffect.DatabaseEnrollmentNames(owner.Registry.Scope, bao.Enrollment.Generation)
		if err != nil || bao.Enrollment.ReadLease == nil {
			return nil, nil, dborderowner.ErrInvalid
		}
		owner.OpenBao.Enrollment.ReadLease = databaseEnrollmentLeaseReader(names, bao.Enrollment.ReadLease)
	}
	runtime, err := OpenNativeOwner(ctx, owner)
	if err != nil {
		return nil, nil, err
	}
	probe := nativeDatabaseProviderProbe(owner.Registry.Scope, runtime.registry.ConfirmProviderWriter, checkCNPG.Confirm, checkBao.Confirm)
	return runtime, probe, nil
}

func databaseEnrollmentLeaseReader(names dbordereffect.OpenBaoDatabaseEnrollmentNames,
	read func(context.Context, dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error),
) func(context.Context, dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error) {
	return func(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error) {
		name, err := names.OrderName(query.Claim.Target.Binding.SourceID)
		if err != nil {
			return dbordereffect.OpenBaoBindingEnrollmentLease{}, nil, dborderowner.ErrDenied
		}
		lease, signature, err := read(ctx, query)
		if err != nil {
			return dbordereffect.OpenBaoBindingEnrollmentLease{}, nil, err
		}
		if lease.Role != name || lease.Policy != name {
			return dbordereffect.OpenBaoBindingEnrollmentLease{}, nil, dborderowner.ErrDenied
		}
		return lease, signature, nil
	}
}

func nativeDatabaseProviderProbe(scope dborderowner.Scope, checkWriter func(context.Context, dborderowner.Scope) error,
	checkCNPG, checkOpenBao func(context.Context) (time.Time, error),
) dborderowner.DatabaseProviderProbe {
	return func(ctx context.Context, asked dborderowner.Scope, class string) (time.Time, error) {
		if ctx == nil || ctx.Err() != nil || asked != scope {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		if class != spec.DatabaseClassPostgresSmall {
			return time.Time{}, nil
		}
		started := time.Now()
		ctx, cancel := context.WithDeadline(ctx, started.Add(dborderowner.DatabaseProviderProbeLifetime))
		defer cancel()
		group, checks := errgroup.WithContext(ctx)
		group.Go(func() error { return checkWriter(checks, scope) })
		var cnpgUntil, baoUntil time.Time
		group.Go(func() (err error) { cnpgUntil, err = checkCNPG(checks); return err })
		group.Go(func() (err error) { baoUntil, err = checkOpenBao(checks); return err })
		until, _ := ctx.Deadline()
		if err := group.Wait(); err != nil || ctx.Err() != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		for _, confirmed := range [...]time.Time{cnpgUntil, baoUntil} {
			if confirmed.Before(until) {
				until = confirmed
			}
		}
		if !time.Now().Before(until) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return until.UTC(), nil
	}
}

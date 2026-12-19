// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"fmt"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NativeDatabaseProviderProfileSession exposes the read capabilities of one
// enrolled writer. The active writer owns its registry pool and credentials.
type NativeDatabaseProviderProfileSession struct {
	Scope                               dborderowner.Scope
	TargetID, ComponentID, ClusterID    string
	VaultAudience, ProviderNamespaceUID string
	Vault                               vaultkv.Endpoint
	ReadTarget                          func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error)
	ConfirmWriter                       func(context.Context, dborderowner.Scope) error
	ReadProvider                        func(context.Context) (NativeDatabaseProviderObservation, error)
}

// NativeDatabaseProviderObservation identifies the current physical binding
// store after native OpenBao and CNPG checks.
type NativeDatabaseProviderObservation struct {
	Enrollment databaseidentity.OpenBaoEnrollment
	ValidUntil time.Time
}

// ProviderProfileSession binds a read-only profile to an existing native
// writer. config and probe are the trusted configuration of that writer.
// vaultAudience is the installation's enrolled workload Vault audience.
func (o *NativeOwner) ProviderProfileSession(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig, vaultAudience string,
) (NativeDatabaseProviderProfileSession, error) {
	var none NativeDatabaseProviderProfileSession
	if o == nil || o.registry == nil || o.Coordinator == nil || vaultAudience == "" {
		return none, dborderowner.ErrInvalid
	}
	installed := o.Coordinator.config
	registry := config.Registry
	namespace := config.CNPG.Writer.Namespace
	audit := config.OpenBao.NativeIssuer.Audit
	if !registry.EnvironmentScoped || !installed.EnvironmentScoped || installed.ControllerHomeAccountID == "" ||
		registry.Scope != installed.Scope || registry.ClusterID != installed.ClusterID ||
		registry.NamespaceUID != installed.NamespaceUID || registry.Vault != installed.Vault ||
		namespace.Scope != installed.Scope || namespace.NamespaceUID != installed.NamespaceUID || namespace.ClusterID != installed.ClusterID ||
		config.OpenBao.Broker.Scope != registry.Scope || config.OpenBao.Broker.Vault != registry.Vault ||
		config.OpenBao.Broker.VaultPathPrefix != registry.VaultPathPrefix || audit.Vault != registry.Vault {
		return none, dborderowner.ErrInvalid
	}
	workload := installed.InstallationWorkload
	workload.RequiredPlatforms = slices.Clone(workload.RequiredPlatforms)
	targets := InstallationRegistry{
		InstallationID: installed.Scope.InstallationID, ControllerID: installed.ControllerID,
		HomeAccountID: installed.ControllerHomeAccountID, ClusterID: installed.ClusterID,
		VaultAudience: vaultAudience, Workload: workload, Targets: o.Coordinator.target.reader,
	}
	if _, err := bindOrderTarget(targets.Targets, installed.Scope, targets.ControllerID, targets.HomeAccountID, targets.Workload); err != nil {
		return none, err
	}
	checkCNPG, checkBao, err := newNativeProviderChecks(config, probe)
	if err != nil {
		return none, err
	}
	expected := databaseidentity.OpenBaoEnrollment{Generation: config.OpenBao.Enrollment.Generation,
		NamespaceID: audit.NamespaceID, MountAccessor: audit.MountAccessor}
	spki := config.OpenBao.Broker.ServerSPKISHA256
	return NativeDatabaseProviderProfileSession{
		Scope: installed.Scope, TargetID: workload.TargetID, ComponentID: workload.ComponentID,
		ClusterID: installed.ClusterID, VaultAudience: vaultAudience, ProviderNamespaceUID: installed.NamespaceUID, Vault: installed.Vault,
		ReadTarget: func(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
			if scope != installed.Scope {
				return nil, dborderowner.ErrDenied
			}
			return targets.ReadTarget(ctx, scope)
		},
		ConfirmWriter: o.registry.ConfirmProviderWriter,
		ReadProvider: func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
			return readCurrentNativeProvider(ctx, checkCNPG.Confirm, func(ctx context.Context) (dbordereffect.OpenBaoCurrentSource, error) {
				source, err := checkBao.AttestSource(ctx, audit)
				if err != nil || source.Audit != audit || source.ServerSPKI != spki || source.Enrollment != expected {
					return dbordereffect.OpenBaoCurrentSource{}, dborderowner.ErrUnavailable
				}
				return source, nil
			})
		},
	}, nil
}

func newNativeProviderChecks(owner NativeOwnerConfig, config NativeDatabaseProviderProbeConfig,
) (*dbordereffect.CNPGProviderProbe, *dbordereffect.OpenBaoProviderProbe, error) {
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
	return checkCNPG, checkBao, nil
}

func readCurrentNativeProvider(ctx context.Context, checkCNPG func(context.Context) (time.Time, error),
	attestOpenBao func(context.Context) (dbordereffect.OpenBaoCurrentSource, error),
) (NativeDatabaseProviderObservation, error) {
	var none NativeDatabaseProviderObservation
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	group, check := errgroup.WithContext(ctx)
	var cnpgUntil time.Time
	group.Go(func() (err error) {
		cnpgUntil, err = checkCNPG(check)
		return err
	})
	var bao dbordereffect.OpenBaoCurrentSource
	group.Go(func() (err error) {
		bao, err = attestOpenBao(check)
		return err
	})
	if err := group.Wait(); err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	until := deadline
	if cnpgUntil.Before(until) {
		until = cnpgUntil
	}
	if bao.ExpiresAt.Before(until) {
		until = bao.ExpiresAt
	}
	now := time.Now()
	if !now.Before(until) || bao.MeasuredAt.Before(started) || bao.MeasuredAt.After(now) || !bao.Enrollment.Valid() {
		return none, dborderowner.ErrUnavailable
	}
	return NativeDatabaseProviderObservation{Enrollment: bao.Enrollment, ValidUntil: until.UTC()}, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// NewInstallationAdmissionCheck rechecks the saved declaration and its live
// federation before the writer accepts a proof from the enrolled signer. The
// original tenant's request authorization belongs to the append-only Iori
// declaration. The writer's read authenticates its own scope and assignment.
func NewInstallationAdmissionCheck(registry InstallationRegistry, binding InstallationScopeBinding) (dborderproof.Check[dborderowner.Admission], error) {
	scope := binding.Scope
	if err := validInstallationAdmissionReader(registry, scope); err != nil {
		return nil, err
	}
	if binding.ControllerID != registry.ControllerID || binding.HomeAccountID != registry.HomeAccountID ||
		binding.ClusterID != registry.ClusterID || binding.VaultAudience != registry.VaultAudience ||
		!time.Now().Before(binding.ExpiresAt) {
		return nil, dborderowner.ErrDenied
	}
	return func(ctx context.Context, fact dborderowner.Admission) (bool, time.Time, error) {
		current, err := readInstallationAdmission(ctx, registry, scope, fact)
		if errors.Is(err, dborderowner.ErrDenied) {
			return false, time.Time{}, nil
		}
		if err != nil {
			return false, time.Time{}, err
		}
		if !binding.coversLease(current) {
			return false, time.Time{}, nil
		}
		return true, binding.ExpiresAt, nil
	}, nil
}

// NewInstallationAdmissionConfig supplies the existing independent signer
// with its own authenticated Iori reader and live provider authorization. It
// gives the signer no order registry or native write credentials.
func NewInstallationAdmissionConfig(registry InstallationRegistry, settings dborderproof.Settings, key dborderproof.SigningKey,
	authorize dborderproof.Check[dborderowner.Admission],
) (NativeAdmissionConfig, error) {
	if authorize == nil {
		return NativeAdmissionConfig{}, dborderowner.ErrInvalid
	}
	return newInstallationAdmissionConfig(registry, settings, key, func(ctx context.Context, _ InstallationScopeBinding, fact dborderowner.Admission) (bool, time.Time, error) {
		return authorize(ctx, fact)
	})
}

// NewInstallationProviderAdmissionConfig authorizes a saved order only while
// the installed provider confirms the exact assignment and federation binding.
// A zero provider expiry without an error denies admission.
func NewInstallationProviderAdmissionConfig(registry InstallationRegistry, settings dborderproof.Settings, key dborderproof.SigningKey,
	confirm func(context.Context, InstallationScopeBinding) (time.Time, error),
) (NativeAdmissionConfig, error) {
	if confirm == nil {
		return NativeAdmissionConfig{}, dborderowner.ErrInvalid
	}
	return newInstallationAdmissionConfig(registry, settings, key, func(ctx context.Context, binding InstallationScopeBinding, _ dborderowner.Admission) (bool, time.Time, error) {
		until, err := confirm(ctx, binding)
		return !until.IsZero(), until, err
	})
}

func newInstallationAdmissionConfig(registry InstallationRegistry, settings dborderproof.Settings, key dborderproof.SigningKey,
	authorize func(context.Context, InstallationScopeBinding, dborderowner.Admission) (bool, time.Time, error),
) (NativeAdmissionConfig, error) {
	var empty NativeAdmissionConfig
	if !settings.EnvironmentScoped || settings.ControllerSubjectID != "service_account:"+registry.ControllerID ||
		settings.ClusterID != registry.ClusterID {
		return empty, dborderowner.ErrInvalid
	}
	registry.Workload.RequiredPlatforms = slices.Clone(registry.Workload.RequiredPlatforms)
	if err := validInstallationAdmissionReader(registry, settings.Scope); err != nil {
		return empty, err
	}
	scope := settings.Scope
	return NativeAdmissionConfig{
		Settings: settings, ControllerHomeAccountID: registry.HomeAccountID, InstallationWorkload: registry.Workload,
		Targets: registry.Targets, Key: key, Authorize: func(ctx context.Context, fact dborderowner.Admission) (bool, time.Time, error) {
			assignment, err := readInstallationAdmission(ctx, registry, scope, fact)
			if errors.Is(err, dborderowner.ErrDenied) {
				return false, time.Time{}, nil
			}
			if err != nil {
				return false, time.Time{}, err
			}
			ctx, cancel := context.WithDeadline(ctx, assignment.ExpiresAt)
			defer cancel()
			allowed, policyUntil, err := authorize(ctx, assignment, fact)
			if err != nil || !allowed {
				return false, time.Time{}, err
			}
			if ctx.Err() != nil || !time.Now().Before(policyUntil) {
				return false, time.Time{}, dborderowner.ErrUnavailable
			}
			ctx, cancelPolicy := context.WithDeadline(ctx, policyUntil)
			defer cancelPolicy()
			current, err := readInstallationAdmission(ctx, registry, scope, fact)
			if errors.Is(err, dborderowner.ErrDenied) {
				return false, time.Time{}, nil
			}
			if err != nil {
				return false, time.Time{}, err
			}
			if ctx.Err() != nil {
				return false, time.Time{}, dborderowner.ErrUnavailable
			}
			if !assignment.coversLease(current) {
				return false, time.Time{}, nil
			}
			until, _ := ctx.Deadline()
			return true, until.UTC(), nil
		},
	}, nil
}

func validInstallationAdmissionReader(registry InstallationRegistry, scope dborderowner.Scope) error {
	if registry.InstallationID != scope.InstallationID || registry.HomeAccountID == "" ||
		!jwsv1.ValidID(registry.ClusterID) || registry.VaultAudience == "" {
		return dborderowner.ErrInvalid
	}
	_, err := bindOrderTarget(registry.Targets, scope, registry.ControllerID, registry.HomeAccountID, registry.Workload)
	return err
}

func readInstallationAdmission(ctx context.Context, registry InstallationRegistry, scope dborderowner.Scope,
	fact dborderowner.Admission,
) (InstallationScopeBinding, error) {
	var empty InstallationScopeBinding
	if ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if fact.Key.Scope != scope || fact.ControllerSubjectID != "service_account:"+registry.ControllerID ||
		fact.Class != spec.DatabaseClassPostgresSmall {
		return empty, dborderowner.ErrDenied
	}
	target, err := registry.ReadTarget(ctx, scope)
	if err != nil || ctx.Err() != nil {
		return empty, safeError(err)
	}
	assignment := registry.binding(scope, target)
	if assignment.Generation != fact.AssignmentGeneration || assignment.Revision != fact.SpecRevision ||
		assignment.SpecDigest != fact.SpecDigest || assignment.TargetsDigest != fact.ProtectedTargetsDigest ||
		!slices.ContainsFunc(target.GetCurrent().GetSpec().GetDatabaseRequests(), func(request *ioriv1.DatabaseRequest) bool {
			return request.GetId() == fact.Key.RequestID && request.GetClass() == fact.Class
		}) {
		return empty, dborderowner.ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(assignment.ExpiresAt) {
		return empty, dborderowner.ErrUnavailable
	}
	return assignment, nil
}

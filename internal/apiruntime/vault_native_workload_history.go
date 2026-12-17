// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type nativeWorkloadHistoryStore interface {
	ListInstallationWorkloadEnrollmentHistory(context.Context, store.WorkloadEnrollmentInstallation, string, int) ([]store.WorkloadEnrollmentHistoryEntry, error)
}

type nativeApplicationWorkloadHistoryStore interface {
	ListApplicationWorkloadEnrollmentHistory(context.Context, store.WorkloadEnrollmentInstallation, store.Address, string, int) ([]store.WorkloadEnrollmentHistoryEntry, error)
}

var _ nativeApplicationWorkloadHistoryStore = (*store.Store)(nil)

const nativeWorkloadHistoryPageSize = 24

func (r nativeWorkloadProjection) workloadEnrollmentInstallation() store.WorkloadEnrollmentInstallation {
	pin := r.config.Installation
	return store.WorkloadEnrollmentInstallation{
		ControllerHomeAccountID: pin.ControllerHomeAccountID, ControllerSubjectID: pin.ControllerSubjectID, TargetID: pin.TargetID,
		ClusterID: r.cluster, Audience: r.audience,
	}
}

func (r nativeWorkloadProjection) history(ctx context.Context, after string) (vaultgrant.NativeWorkloadKeyPage, error) {
	if r.historyStore == nil || ctx.Err() != nil {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	rows, err := r.historyStore.ListInstallationWorkloadEnrollmentHistory(ctx, r.workloadEnrollmentInstallation(), after, nativeWorkloadHistoryPageSize)
	if err != nil {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	return r.resolveWorkloadHistory(ctx, rows)
}

func (r nativeWorkloadProjection) applicationHistory(ctx context.Context, scope vaultgrant.NativeWorkloadApplication, after string) (vaultgrant.NativeWorkloadKeyPage, error) {
	application, valid := nativeWorkloadApplicationAddress(scope)
	repository, ok := r.historyStore.(nativeApplicationWorkloadHistoryStore)
	if !valid || !ok || ctx == nil || ctx.Err() != nil || (after != "" && !ids.IsValid(after, "soc")) {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	rows, err := repository.ListApplicationWorkloadEnrollmentHistory(ctx, r.workloadEnrollmentInstallation(), application, after, nativeWorkloadHistoryPageSize)
	if err != nil || ctx.Err() != nil || len(rows) > nativeWorkloadHistoryPageSize {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	previous := after
	for _, row := range rows {
		if row.Address != application || !ids.IsValid(row.ClientID, "soc") || row.ClientID <= previous ||
			!ids.IsValid(row.ServiceAccountID, "sva") || row.Generation < 1 || !registrationversion.Valid(row.ExpiresAt) {
			return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
		}
		previous = row.ClientID
	}
	return r.resolveWorkloadHistory(ctx, rows)
}

func (r nativeWorkloadProjection) resolveWorkloadHistory(ctx context.Context, rows []store.WorkloadEnrollmentHistoryEntry) (vaultgrant.NativeWorkloadKeyPage, error) {
	if ctx.Err() != nil || len(rows) > nativeWorkloadHistoryPageSize {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}

	// The history query may include former assignments. Resolve current key
	// ownership independently so a change of controller alone never clears it.
	type selection struct {
		current *store.WorkloadEnrollment
	}
	current := make(map[store.Address]*selection)
	group, readCtx := errgroup.WithContext(ctx)
	group.SetLimit(4)
	for _, row := range rows {
		if current[row.Address] != nil {
			continue
		}
		result := new(selection)
		current[row.Address] = result
		group.Go(func() error {
			chosen, err := r.enrollments.ReadWorkloadEnrollment(readCtx, row.Address, r.cluster)
			if err != nil || readCtx.Err() != nil {
				return vaultkv.ErrUnavailable
			}
			if chosen != nil && (chosen.Address != row.Address || chosen.ClusterID != r.cluster ||
				chosen.ServiceAccountID != row.ServiceAccountID || !ids.IsValid(chosen.ClientID, "soc") ||
				!workloaddelivery.ValidSubjectTokenAudience(chosen.Audience) ||
				!registrationversion.Valid(chosen.NativeSourceVersion) || !registrationversion.Valid(chosen.ExpiresAt)) {
				return vaultkv.ErrUnavailable
			}
			result.current = chosen
			return nil
		})
	}
	if group.Wait() != nil || ctx.Err() != nil {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}

	result := vaultgrant.NativeWorkloadKeyPage{Entries: make([]vaultgrant.NativeWorkloadKey, 0, len(rows))}
	now := time.Now()
	for _, row := range rows {
		chosen := current[row.Address].current
		if chosen != nil && (chosen.ServiceAccountID != row.ServiceAccountID ||
			(chosen.ClientID == row.ClientID && (chosen.Audience != r.audience || !chosen.ExpiresAt.Equal(row.ExpiresAt)))) {
			return vaultgrant.NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
		}
		var selectedClientID string
		if chosen != nil && chosen.Audience == r.audience && now.Before(chosen.ExpiresAt) {
			selectedClientID = chosen.ClientID
		}
		result.Entries = append(result.Entries, vaultgrant.NativeWorkloadKey{
			AccountID: row.Address.AccountID, ProjectID: row.Address.ProjectID, ApplicationID: row.Address.ApplicationID,
			SubjectID: "service_account:" + row.ServiceAccountID, ClientID: row.ClientID, Generation: row.Generation,
			SelectedClientID: selectedClientID, Retired: selectedClientID != row.ClientID,
		})
	}
	if len(rows) == nativeWorkloadHistoryPageSize {
		result.NextClientID = rows[len(rows)-1].ClientID
	}
	return result, nil
}

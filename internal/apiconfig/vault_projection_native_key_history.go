// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type nativeWorkloadKeyReader interface {
	ReadNativeWorkloadKeys(context.Context, string) (vaultgrant.NativeWorkloadKeyPage, error)
}

type nativeWorkloadKeyGroup struct {
	latest    vaultgrant.NativeWorkloadKey
	byCursor  map[string][]vaultgrant.NativeWorkloadKey
	retired   []string
	withdrawn bool
}

type nativeWorkloadKeyHistory struct {
	reader      nativeWorkloadKeyReader
	base        vaultprojection.DesiredSource
	groups      map[string]*nativeWorkloadKeyGroup
	catalog     nativeWorkloadCatalogReader
	memberships map[string]nativeWorkloadMembership
}

func loadNativeWorkloadKeyHistory(ctx context.Context, reader nativeWorkloadKeyReader, active, actors map[string]string,
) (*nativeWorkloadKeyHistory, map[string]string, map[string][]string, error) {
	history := &nativeWorkloadKeyHistory{reader: reader, groups: make(map[string]*nativeWorkloadKeyGroup)}
	for cursor := ""; ; {
		page, err := reader.ReadNativeWorkloadKeys(ctx, cursor)
		if err != nil || ctx.Err() != nil {
			return nil, nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		for _, key := range page.Entries {
			group := history.groups[key.SubjectID]
			if group == nil {
				group = &nativeWorkloadKeyGroup{latest: key, byCursor: make(map[string][]vaultgrant.NativeWorkloadKey)}
				history.groups[key.SubjectID] = group
			} else if !sameNativeEnrollment(key, group.latest) || key.Generation == group.latest.Generation {
				return nil, nil, nil, vaultprojection.ErrProjectionUnavailable
			} else if key.Generation > group.latest.Generation {
				group.latest = key
			}
			group.byCursor[cursor] = append(group.byCursor[cursor], key)
			if key.Retired {
				group.retired = append(group.retired, key.ClientID)
			}
		}
		if page.NextClientID == "" {
			break
		}
		if page.NextClientID <= cursor {
			return nil, nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		cursor = page.NextClientID
	}
	current := make(map[string]string)
	retired := make(map[string][]string)
	// Active slots need a current verified key. A subject with no active slot
	// may be cleared only when the history proves no selected key remains.
	for subject, client := range active {
		group := history.groups[subject]
		if group == nil || group.latest.ClientID != client || group.latest.Retired {
			return nil, nil, nil, vaultprojection.ErrProjectionUnavailable
		}
	}
	for subject, group := range history.groups {
		if active[subject] == "" {
			if !group.latest.Retired || group.latest.SelectedClientID != "" {
				delete(history.groups, subject)
				continue
			}
			group.withdrawn = true
			group.retired = slices.DeleteFunc(group.retired, func(client string) bool { return client == group.latest.ClientID })
		}
		if actors[subject] != "" {
			return nil, nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		current[subject] = group.latest.ClientID
		if len(group.retired) != 0 {
			retired[subject] = group.retired
		}
	}
	return history, current, retired, nil
}

func sameNativeEnrollment(a, b vaultgrant.NativeWorkloadKey) bool {
	return a.AccountID == b.AccountID && a.ProjectID == b.ProjectID && a.ApplicationID == b.ApplicationID &&
		a.SelectedClientID == b.SelectedClientID
}

func (h *nativeWorkloadKeyHistory) ReadDesired(ctx context.Context, key vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
	return h.readInventory(ctx, key, h.base)
}

func (h *nativeWorkloadKeyHistory) readInventory(ctx context.Context, key vaultprojection.ProjectionKey,
	base vaultprojection.DesiredSource,
) (vaultprojection.Desired, error) {
	group := h.groups[key.SubjectID]
	if group == nil {
		return base.ReadDesired(ctx, key)
	}
	desired := vaultprojection.Desired{Key: key, WorkloadClientID: group.latest.ClientID}
	if !group.withdrawn {
		var err error
		if h.catalog != nil {
			if err := h.memberships[key.SubjectID].verify(ctx, h.catalog, key.SubjectID); err != nil {
				return vaultprojection.Desired{}, err
			}
		}
		desired, err = base.ReadDesired(ctx, key)
		if err != nil {
			return vaultprojection.Desired{}, err
		}
	}
	// Re-read just the pages containing this subject. Each row carries the
	// current selection, even when a newly selected key falls on another page.
	for cursor, expected := range group.byCursor {
		page, err := h.reader.ReadNativeWorkloadKeys(ctx, cursor)
		if err != nil || ctx.Err() != nil {
			return vaultprojection.Desired{}, vaultprojection.ErrProjectionUnavailable
		}
		actual := slices.DeleteFunc(page.Entries, func(entry vaultgrant.NativeWorkloadKey) bool { return entry.SubjectID != key.SubjectID })
		if !slices.Equal(expected, actual) {
			return vaultprojection.Desired{}, vaultprojection.ErrProjectionUnavailable
		}
	}
	desired.RetiredWorkloadClientIDs = slices.Clone(group.retired)
	return desired, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type nativeWorkloadKeyReader interface {
	ReadNativeWorkloadKeys(context.Context, string) (vaultgrant.NativeWorkloadKeyPage, error)
}

type nativeWorkloadInventoryReader interface {
	nativeWorkloadCatalogReader
	nativeWorkloadKeyReader
	nativeApplicationWorkloadReader
}

type nativeWorkloadKeyGroup struct {
	latest    vaultgrant.NativeWorkloadKey
	byCursor  map[string][]vaultgrant.NativeWorkloadKey
	retired   []string
	withdrawn bool
}

type nativeWorkloadKeyHistory struct {
	reader             nativeWorkloadKeyReader
	base               vaultprojection.DesiredSource
	groups             map[string]*nativeWorkloadKeyGroup
	catalog            nativeWorkloadCatalogReader
	applications       nativeApplicationWorkloadReader
	memberships        map[string]nativeWorkloadMembership
	applicationCursors []string
}

func loadNativeWorkloadKeyHistory(ctx context.Context, reader nativeWorkloadInventoryReader, scan nativeWorkloadScan, actors map[string]string,
) (*nativeWorkloadKeyHistory, map[string]string, map[string][]string, error) {
	history := &nativeWorkloadKeyHistory{reader: reader, applications: reader, memberships: scan.memberships}
	current, retired, err := history.load(ctx, scan.clients, actors)
	if err != nil {
		return nil, nil, nil, err
	}
	return history, current, retired, nil
}

func (history *nativeWorkloadKeyHistory) load(ctx context.Context, active, actors map[string]string,
) (map[string]string, map[string][]string, error) {
	history.groups = make(map[string]*nativeWorkloadKeyGroup)
	for cursor := ""; ; {
		page, err := history.reader.ReadNativeWorkloadKeys(ctx, cursor)
		if err != nil || ctx.Err() != nil {
			return nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		if history.applicationCursors != nil {
			history.applicationCursors = append(history.applicationCursors, cursor)
		}
		for _, key := range page.Entries {
			group := history.groups[key.SubjectID]
			if group == nil {
				group = &nativeWorkloadKeyGroup{latest: key, byCursor: make(map[string][]vaultgrant.NativeWorkloadKey)}
				history.groups[key.SubjectID] = group
			} else if !sameNativeEnrollment(key, group.latest) || key.Generation == group.latest.Generation {
				return nil, nil, vaultprojection.ErrProjectionUnavailable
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
			return nil, nil, vaultprojection.ErrProjectionUnavailable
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
			return nil, nil, vaultprojection.ErrProjectionUnavailable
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
			return nil, nil, vaultprojection.ErrProjectionUnavailable
		}
		current[subject] = group.latest.ClientID
		if len(group.retired) != 0 {
			retired[subject] = group.retired
		}
	}
	return current, retired, nil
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
		if h.applicationCursors != nil {
			return vaultprojection.Desired{}, vaultprojection.ErrProjectionUnavailable
		}
		return base.ReadDesired(ctx, key)
	}
	desired := vaultprojection.Desired{Key: key, WorkloadClientID: group.latest.ClientID}
	membership := h.memberships[key.SubjectID]
	var application nativeApplicationWorkloads
	if h.applicationCursors == nil {
		// The global scan detects conflicting installations. PostgreSQL
		// binds the service account and every OAuth key to one Application
		// for their lifetime, so subsequent checks can read that exact scope.
		latest := group.latest
		application = nativeApplicationWorkloads{reader: h.applications, subject: key.SubjectID, app: vaultgrant.NativeWorkloadApplication{
			AccountID: latest.AccountID, ProjectID: latest.ProjectID, ApplicationID: latest.ApplicationID,
		}}
	}
	if !group.withdrawn {
		var err error
		if h.applicationCursors == nil {
			membership.cursor = ""
			if err := membership.verify(ctx, application, key.SubjectID); err != nil {
				return vaultprojection.Desired{}, err
			}
		}
		desired, err = base.ReadDesired(ctx, key)
		if err != nil {
			return vaultprojection.Desired{}, err
		}
		// Recheck application membership after deriving desired state. A new
		// environment can share the same enrollment without changing key history.
		if h.applicationCursors != nil {
			if err := membership.verify(ctx, h.catalog, key.SubjectID); err != nil {
				return vaultprojection.Desired{}, err
			}
		}
	}
	if h.applicationCursors != nil {
		if err := h.verifyApplicationHistory(ctx, group); err != nil {
			return vaultprojection.Desired{}, err
		}
	} else if err := group.verifyScopedHistory(ctx, application); err != nil {
		return vaultprojection.Desired{}, err
	}
	desired.RetiredWorkloadClientIDs = slices.Clone(group.retired)
	return desired, nil
}

func (g *nativeWorkloadKeyGroup) verifyScopedHistory(ctx context.Context, application nativeApplicationWorkloads) error {
	// The global and application pages have different boundaries. Compare
	// all rows and read through the last cursor, including a final empty page.
	var expected []vaultgrant.NativeWorkloadKey
	for _, rows := range g.byCursor {
		expected = append(expected, rows...)
	}
	slices.SortFunc(expected, func(a, b vaultgrant.NativeWorkloadKey) int { return strings.Compare(a.ClientID, b.ClientID) })
	for cursor := ""; ; {
		page, err := application.ReadNativeWorkloadKeys(ctx, cursor)
		size := len(page.Entries)
		if err != nil || ctx.Err() != nil || size > len(expected) || !slices.Equal(expected[:size], page.Entries) {
			return vaultprojection.ErrProjectionUnavailable
		}
		expected = expected[size:]
		if page.NextClientID == "" && len(expected) == 0 {
			return nil
		}
		if size == 0 || page.NextClientID <= cursor || page.NextClientID != page.Entries[size-1].ClientID {
			return vaultprojection.ErrProjectionUnavailable
		}
		cursor = page.NextClientID
	}
}

// Recheck every application history page, including a final empty page at a
// page boundary. A changed cursor or any unexpected row invalidates this proof.
func (h *nativeWorkloadKeyHistory) verifyApplicationHistory(ctx context.Context, group *nativeWorkloadKeyGroup) error {
	for i, cursor := range h.applicationCursors {
		next := ""
		if i+1 < len(h.applicationCursors) {
			next = h.applicationCursors[i+1]
		}
		page, err := h.reader.ReadNativeWorkloadKeys(ctx, cursor)
		if err != nil || ctx.Err() != nil || page.NextClientID != next || !slices.Equal(group.byCursor[cursor], page.Entries) {
			return vaultprojection.ErrProjectionUnavailable
		}
	}
	return nil
}

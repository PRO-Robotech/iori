// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ErrPublishedProjectionStale invalidates a previously started inventory.
var ErrPublishedProjectionStale = errors.New("published Vault projection inventory changed")

type PublishedProjectionStore interface {
	ReadVaultPublishedProjectionPage(context.Context, store.Address, *store.VaultPublishedProjectionCursor, int) (store.VaultPublishedProjectionPage, error)
}

type PublishedProjectionSource interface {
	ReadPublishedVersions(context.Context, PublishedProjectionRequest) (*PublishedProjectionPage, error)
}

// PublishedProjectionEnrollment pins this inventory to one installed
// reconciler, in addition to the Environment and subject selection.
type PublishedProjectionEnrollment struct {
	Scope     ProjectionIntentEnrollment `json:"scope"`
	CallerURI string                     `json:"callerUri"`
}

// PublishedProjectionRequest names one installed Environment and subject.
// A continuation belongs to that same enrollment and observed epoch. EpochOnly
// observes the current epoch without enumerating versions.
type PublishedProjectionRequest struct {
	InstallationID string                     `json:"installationId"`
	ProfileDigest  string                     `json:"profileDigest"`
	AttemptID      string                     `json:"attemptId"`
	Scope          ProjectionIntentEnrollment `json:"scope"`
	After          *PublishedProjectionCursor `json:"after,omitempty"`
	EpochOnly      bool                       `json:"epochOnly,omitempty"`
}

type PublishedProjectionCursor struct {
	Epoch      string `json:"epoch"`
	Kind       string `json:"kind"`
	ResourceID string `json:"resourceId"`
	Version    string `json:"version"`
}

type PublishedProjectionVersion struct {
	Kind       string `json:"kind"`
	ResourceID string `json:"resourceId"`
	Version    string `json:"version"`
	Head       bool   `json:"head"`
}

// PublishedProjectionPage carries the minimum work inventory. Every selector
// derived from it still requires a current exact candidate decision.
type PublishedProjectionPage struct {
	Epoch         string                       `json:"epoch"`
	VaultClientID string                       `json:"vaultClientId"`
	Versions      []PublishedProjectionVersion `json:"versions"`
	Next          *PublishedProjectionCursor   `json:"next,omitempty"`
}

func (q PublishedProjectionRequest) valid() bool {
	if !jwsv1.ValidID(q.InstallationID) || !sha256Tag.MatchString(q.ProfileDigest) || !jwsv1.ValidJTI(q.AttemptID) || !q.Scope.Valid() {
		return false
	}
	if q.After == nil {
		return true
	}
	_, ok := q.After.storeCursor()
	return ok && !q.EpochOnly
}

func (c PublishedProjectionCursor) storeCursor() (store.VaultPublishedProjectionCursor, bool) {
	epoch, epochOK := protectedVersion(c.Epoch)
	version, versionOK := protectedVersion(c.Version)
	return store.VaultPublishedProjectionCursor{Epoch: epoch, Kind: c.Kind, ItemID: c.ResourceID, Version: version},
		epochOK && epoch >= 0 && versionOK && version > 0 && vaultinput.ValidItemID(c.Kind, c.ResourceID)
}

func (v PublishedProjectionVersion) cursor(epoch string) PublishedProjectionCursor {
	return PublishedProjectionCursor{Epoch: epoch, Kind: v.Kind, ResourceID: v.ResourceID, Version: v.Version}
}

// Selectors validates the exact page and derives the normal read and reference
// operations from each published version. A Config value read selects its head.
func (p PublishedProjectionPage) Selectors(q PublishedProjectionRequest) ([]ProjectionCandidateSelector, bool) {
	epoch, ok := protectedVersion(p.Epoch)
	if !q.valid() || !ok || epoch < 0 || !jwsv1.ValidID(p.VaultClientID) || p.Versions == nil ||
		len(p.Versions) > store.MaxVaultPublishedProjectionPage ||
		(q.EpochOnly && (len(p.Versions) != 0 || p.Next != nil)) ||
		(q.After != nil && (p.Epoch != q.After.Epoch || len(p.Versions) == 0)) {
		return nil, false
	}
	if p.Next != nil && (len(p.Versions) != store.MaxVaultPublishedProjectionPage ||
		p.Versions[len(p.Versions)-1].cursor(p.Epoch) != *p.Next) {
		return nil, false
	}
	var previous store.VaultPublishedProjectionCursor
	if q.After != nil {
		previous, _ = q.After.storeCursor()
	}
	scope := q.Scope
	selectors := make([]ProjectionCandidateSelector, 0, len(p.Versions)*3)
	for _, version := range p.Versions {
		position, valid := version.cursor(p.Epoch).storeCursor()
		if !valid || !publishedProjectionAfter(position, previous) {
			return nil, false
		}
		previous = position
		base := ProjectionCandidateSelector{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			EnvironmentID: scope.EnvironmentID, SubjectID: scope.SubjectID, ClientID: p.VaultClientID,
			Kind: version.Kind, ResourceID: version.ResourceID, ResourceVersion: version.Version}
		if version.Kind == string(vaultkv.KindSecret) || version.Head {
			base.Purpose, base.RPC = vaultkv.PurposeRead, ioriv1.SecretService_ReadValue_FullMethodName
			if version.Kind == string(vaultkv.KindConfig) {
				base.RPC = ioriv1.ConfigService_Get_FullMethodName
			}
			selectors = append(selectors, base)
		}
		base.Purpose, base.RPC = vaultkv.PurposeReference, ioriv1.EnvironmentService_ValidateSpec_FullMethodName
		selectors = append(selectors, base)
		base.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
		selectors = append(selectors, base)
	}
	return selectors, true
}

func publishedProjectionAfter(position, previous store.VaultPublishedProjectionCursor) bool {
	if position.Kind != previous.Kind {
		return position.Kind > previous.Kind
	}
	if position.ItemID != previous.ItemID {
		return position.ItemID > previous.ItemID
	}
	return position.Version > previous.Version
}

func (a *ProjectionAuthority) readPublishedVersions(ctx context.Context, query PublishedProjectionRequest) (*PublishedProjectionPage, error) {
	if ctx.Err() != nil || !protectedDependencies(a.published) || a.clientBindings[query.Scope.PrimaryClientID] == "" {
		return nil, vaultkv.ErrUnavailable
	}
	scope := query.Scope
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
		EnvironmentID: scope.EnvironmentID}
	var after *store.VaultPublishedProjectionCursor
	if query.After != nil {
		cursor, ok := query.After.storeCursor()
		if !ok {
			return nil, vaultkv.ErrInvalid
		}
		after = &cursor
	}
	limit := store.MaxVaultPublishedProjectionPage
	if query.EpochOnly {
		limit = 0
	}
	page, err := a.published.ReadVaultPublishedProjectionPage(ctx, address, after, limit)
	switch {
	case ctx.Err() != nil:
		return nil, vaultkv.ErrUnavailable
	case errors.Is(err, store.ErrVaultPublishedProjectionEpoch), errors.Is(err, store.ErrNotFound) && after != nil:
		return nil, ErrPublishedProjectionStale
	case errors.Is(err, store.ErrNotFound):
		return nil, nil
	case err != nil || page.Versions == nil:
		return nil, vaultkv.ErrUnavailable
	}
	result := PublishedProjectionPage{Epoch: decimal(page.Epoch), VaultClientID: a.clientBindings[scope.PrimaryClientID],
		Versions: make([]PublishedProjectionVersion, 0, len(page.Versions))}
	for _, version := range page.Versions {
		result.Versions = append(result.Versions, PublishedProjectionVersion{Kind: version.Kind, ResourceID: version.ItemID,
			Version: decimal(version.Version), Head: version.Head})
	}
	if next := page.Next; next != nil {
		result.Next = &PublishedProjectionCursor{Epoch: decimal(next.Epoch), Kind: next.Kind, ResourceID: next.ItemID, Version: decimal(next.Version)}
	}
	if _, ok := result.Selectors(query); !ok || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return &result, nil
}

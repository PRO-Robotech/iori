// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxProjectProjectionEnvironments = 50_000

type projectProjectionEpoch struct {
	WALGeneration string `json:"walGeneration"`
	Count         int64  `json:"count"`
	Digest        string `json:"digest"`
}

func (e projectProjectionEpoch) valid() bool {
	return validProjectWALGeneration(e.WALGeneration) && e.Count >= 0 && e.Count <= maxProjectProjectionEnvironments &&
		sha256Tag.MatchString(e.Digest)
}

// A decimal string preserves the full WAL generation in canonical JSON.
func validProjectWALGeneration(value string) bool {
	generation, err := strconv.ParseUint(value, 10, 64)
	return err == nil && generation != 0 && strconv.FormatUint(generation, 10) == value
}

type projectProjectionCursor struct {
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

func (c projectProjectionCursor) valid() bool {
	return jwsv1.ValidApplicationID(c.ApplicationID) && jwsv1.ValidEnvironmentID(c.EnvironmentID)
}

func (c projectProjectionCursor) after(previous projectProjectionCursor) bool {
	return c.ApplicationID > previous.ApplicationID ||
		(c.ApplicationID == previous.ApplicationID && c.EnvironmentID > previous.EnvironmentID)
}

func (e ProjectProjectionEnvironment) cursor() projectProjectionCursor {
	return projectProjectionCursor{ApplicationID: e.ApplicationID, EnvironmentID: e.EnvironmentID}
}

type projectProjectionPage struct {
	WALGeneration string                         `json:"walGeneration"`
	Scanned       int                            `json:"scanned"`
	Environments  []ProjectProjectionEnvironment `json:"environments"`
	Next          *projectProjectionCursor       `json:"next,omitempty"`
}

func (p projectProjectionPage) valid(request projectProjectionPacket) bool {
	if p.WALGeneration != request.WALGeneration || p.Scanned < len(p.Environments) || p.Scanned > store.MaxVaultProjectionEnvironmentPage ||
		(request.After != nil && p.Scanned == 0) || !validProjectProjectionEnvironments(p.Environments) {
		return false
	}
	if p.Next != nil && (p.Scanned != store.MaxVaultProjectionEnvironmentPage || !p.Next.valid() ||
		(request.After != nil && !p.Next.after(*request.After))) {
		return false
	}
	if len(p.Environments) == 0 {
		return true
	}
	if request.After != nil && !p.Environments[0].cursor().after(*request.After) {
		return false
	}
	if p.Next == nil {
		return true
	}
	last := p.Environments[len(p.Environments)-1].cursor()
	if len(p.Environments) == p.Scanned {
		return last == *p.Next
	}
	return !last.after(*p.Next)
}

func (a *ProjectionAuthority) readProjectEpoch(ctx context.Context, scope ProjectProjectionScope) (*projectProjectionEpoch, error) {
	epoch, err := a.projectInventory.ReadVaultProjectionProjectEpoch(ctx, scope.AccountID, scope.ProjectID)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	result := projectProjectionEpoch{WALGeneration: strconv.FormatUint(epoch.WALGeneration, 10), Count: epoch.Count, Digest: epoch.Digest}
	if !result.valid() {
		return nil, vaultkv.ErrUnavailable
	}
	return &result, nil
}

func (a *ProjectionAuthority) readProjectPage(ctx context.Context, request projectProjectionPacket) (*projectProjectionPage, error) {
	var after *store.VaultProjectionEnvironmentCursor
	if request.After != nil {
		after = &store.VaultProjectionEnvironmentCursor{ApplicationID: request.After.ApplicationID, EnvironmentID: request.After.EnvironmentID}
	}
	scope := request.Scope
	page, err := a.projectInventory.ReadVaultProjectionEnvironmentPage(ctx, scope.AccountID, scope.ProjectID, after,
		store.MaxVaultProjectionEnvironmentPage)
	if err != nil || ctx.Err() != nil || page.Environments == nil || len(page.Environments) > store.MaxVaultProjectionEnvironmentPage {
		return nil, vaultkv.ErrUnavailable
	}
	result := projectProjectionPage{WALGeneration: strconv.FormatUint(page.WALGeneration, 10), Scanned: len(page.Environments),
		Environments: make([]ProjectProjectionEnvironment, 0, len(page.Environments))}
	for _, environment := range page.Environments {
		result.Environments = append(result.Environments, projectProjectionFromStore(environment))
	}
	if page.Next != nil {
		result.Next = &projectProjectionCursor{ApplicationID: page.Next.ApplicationID, EnvironmentID: page.Next.EnvironmentID}
	}
	if !result.valid(request) {
		return nil, vaultkv.ErrUnavailable
	}
	result.Environments, err = a.registeredProjectEnvironments(ctx, scope, result.Environments)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

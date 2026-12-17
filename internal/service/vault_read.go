// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (a *Secrets) Get(ctx context.Context, request *ioriv1.GetSecretRequest) (*ioriv1.VaultItemMetadata, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	item, registration, err := a.service.readVaultMetadata(ctx, caller, secretKind, request.GetSecretId(), false)
	if err != nil {
		return nil, err
	}
	return vaultMetadata(*item, registration), nil
}

func (a *Configs) Get(ctx context.Context, request *ioriv1.GetConfigRequest) (*ioriv1.GetConfigResponse, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	includeValues := request.GetIncludeValues()
	item, registration, err := a.service.readVaultMetadata(ctx, caller, configKind, request.GetConfigId(), includeValues)
	if err != nil {
		return nil, err
	}
	result := &ioriv1.GetConfigResponse{Config: vaultMetadata(*item, registration)}
	if includeValues {
		if registration != "registered" {
			return nil, apierror.NotFound()
		}
		result.Values, err = a.service.readVaultValues(ctx, caller, configKind, *item, ioriv1.ConfigService_Get_FullMethodName)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (a *Secrets) ReadValue(ctx context.Context, request *ioriv1.ReadSecretValueRequest) (*ioriv1.ReadSecretValueResponse, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	version := request.GetInput().GetVersion()
	if version < 1 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/version", "RANGE", "provide a positive exact version")
	}
	s := a.service
	item, err := s.locateVaultItem(ctx, caller, secretKind, request.GetSecretId(), false)
	if err != nil {
		return nil, err
	}
	if err := s.admitVaultItem(ctx, caller, secretKind, *item, secretKind.readVal); err != nil {
		return nil, err
	}
	versioned, err := s.readScopedVaultItem(ctx, *item, version)
	if err != nil {
		return nil, err
	}
	values, err := s.readVaultValues(ctx, caller, secretKind, *versioned, ioriv1.SecretService_ReadValue_FullMethodName)
	if err != nil {
		return nil, err
	}
	return &ioriv1.ReadSecretValueResponse{Secret: vaultMetadata(*versioned, "registered"), Values: values}, nil
}

func (a *Secrets) List(ctx context.Context, request *ioriv1.ListVaultItemsRequest) (*ioriv1.ListSecretsResponse, error) {
	items, next, err := a.service.listVaultItems(ctx, secretKind, ioriv1.SecretService_List_FullMethodName, request)
	if err != nil {
		return nil, err
	}
	return &ioriv1.ListSecretsResponse{Secrets: items, NextPageToken: next}, nil
}

func (a *Configs) List(ctx context.Context, request *ioriv1.ListVaultItemsRequest) (*ioriv1.ListConfigsResponse, error) {
	items, next, err := a.service.listVaultItems(ctx, configKind, ioriv1.ConfigService_List_FullMethodName, request)
	if err != nil {
		return nil, err
	}
	return &ioriv1.ListConfigsResponse{Configs: items, NextPageToken: next}, nil
}

func (s *Service) listVaultItems(ctx context.Context, kind vaultKind, rpc string,
	request *ioriv1.ListVaultItemsRequest) ([]*ioriv1.VaultItemMetadata, *string, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, nil, err
	}
	var filter, token *string
	if request != nil {
		filter, token = request.Filter, request.PageToken
	}
	page, err := parseCatalogPage(request.GetPageSize(), filter, token)
	if err != nil {
		return nil, nil, err
	}
	env, err := s.authorizedEnvironment(ctx, caller, request.GetEnvironmentId(), kind.list, false)
	if err != nil {
		return nil, nil, err
	}
	if !vaultAddressMatches(caller, env.Address) || env.Address.EnvironmentID != request.GetEnvironmentId() {
		return nil, nil, apierror.NotFound()
	}
	scope := newCursorScope(caller, rpc, env.Address, page.name)
	return readCatalogPage(ctx, s, caller, s.vault.cursors, scope, page,
		func(ctx context.Context, address store.Address, query store.CatalogQuery, next func([]store.VaultItem) (bool, error)) error {
			return s.vault.repo.ScanVaultItems(ctx, address, kind.name, query, func(item store.VaultItem) (bool, error) {
				return next([]store.VaultItem{item})
			})
		}, func(ctx context.Context, item store.VaultItem) (*ioriv1.VaultItemMetadata, pagetoken.Cursor, error) {
			if item.Address != env.Address || item.Kind != kind.name || !vaultinput.ValidItemID(kind.name, item.ID) {
				return nil, pagetoken.Cursor{}, apierror.Dependency()
			}
			registration, err := s.vaultReadAccess(ctx, caller, kind, item)
			if err != nil || registration == "" {
				return nil, pagetoken.Cursor{}, err
			}
			return vaultMetadata(item, registration), pagetoken.Cursor{ID: item.ID, CreatedAt: item.CreatedAt}, nil
		})
}

func (s *Service) readVaultMetadata(ctx context.Context, caller attempt, kind vaultKind, id string, includeValues bool) (*store.VaultItem, string, error) {
	item, err := s.locateVaultItem(ctx, caller, kind, id, false)
	if err != nil {
		return nil, "", err
	}
	registration, err := s.vaultReadAccess(ctx, caller, kind, *item)
	if err != nil {
		return nil, "", err
	}
	if registration == "" {
		return nil, "", apierror.NotFound()
	}
	// Value reads are charged after the additional value-access check.
	if !includeValues {
		if err := s.chargeRequest(ctx, caller, item.Address, false); err != nil {
			return nil, "", err
		}
	}
	current, err := s.readScopedVaultItem(ctx, *item, 0)
	if err != nil {
		return nil, "", err
	}
	return current, registration, nil
}

func (s *Service) vaultReadAccess(ctx context.Context, caller attempt, kind vaultKind, item store.VaultItem) (string, error) {
	if item.DeletedAt != nil {
		return "", nil
	}
	readable, err := s.catalogPermission(ctx, caller, kind.object(item.ID), kind.read)
	if err != nil {
		return "", err
	}
	creator := isDraftCreator(caller, item.Creator)
	if !readable && !creator {
		return "", nil
	}
	registration, err := s.vaultRegistration(ctx, item)
	if err != nil {
		return "", err
	}
	if registration == VaultRegistered {
		if readable {
			return "registered", nil
		}
		return "", nil
	}
	if registration != VaultPending || !creator {
		return "", nil
	}
	readable, err = s.catalogPermission(ctx, caller, "iori_environment:"+item.Address.EnvironmentID, kind.create)
	if err != nil || !readable {
		return "", err
	}
	return "pending", nil
}

func (s *Service) readScopedVaultItem(ctx context.Context, item store.VaultItem, version int64) (*store.VaultItem, error) {
	current, err := s.vault.repo.ReadVaultItem(ctx, item.Address, item.Kind, item.ID, version)
	if err != nil {
		return nil, storageError(err)
	}
	if current == nil || current.DeletedAt != nil {
		return nil, apierror.NotFound()
	}
	if current.Address != item.Address || current.Kind != item.Kind || current.ID != item.ID || current.SourceVersion != item.SourceVersion ||
		current.Version <= 0 || (version != 0 && current.Version != version) {
		return nil, apierror.Dependency()
	}
	return current, nil
}

func (s *Service) readVaultValues(ctx context.Context, caller attempt, kind vaultKind, item store.VaultItem, rpc string) (map[string]string, error) {
	admit := func(ctx context.Context, visibleRelation string) error {
		if kind.name == "config" {
			if err := s.checkAccess(ctx, caller, kind.object(item.ID), kind.read, ""); err != nil {
				return err
			}
		}
		return s.admitVaultItemWithVisibility(ctx, caller, kind, item, kind.readVal, visibleRelation)
	}
	// Only the initial Config check reports a values denial for visible metadata.
	visibleRelation := ""
	if kind.name == "config" {
		visibleRelation = kind.read
	}
	if err := admit(ctx, visibleRelation); err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, item.Address, false); err != nil {
		return nil, err
	}
	sourceVersion, err := parseVaultSourceVersion(item.SourceVersion)
	if err != nil {
		return nil, err
	}
	target := vaultTarget(item.Address, kind.name, item.ID, item.Version)
	path, err := s.vault.transport.Path(target)
	if err != nil || path == "" || path != item.Path {
		return nil, apierror.Dependency()
	}
	scope := vaultkv.Access{Actor: caller.actor, RPC: rpc, RegistrationSourceVersion: sourceVersion}
	values, err := s.vault.transport.Read(ctx, scope, target)
	if err == vaultkv.ErrConfigACLNotApplied && kind == configKind && strings.HasPrefix(caller.actor.SubjectID, "user:") {
		// A fresh transport call creates its own attempt and proof challenge
		// before dispatch. Keep this wait within the original request.
		wait, finish := context.WithTimeout(ctx, 7*time.Second)
		defer finish()
		for _, delay := range [...]time.Duration{300 * time.Millisecond, 700 * time.Millisecond, time.Second, 2 * time.Second} {
			select {
			case <-wait.Done():
				return nil, apierror.Dependency()
			case <-time.After(delay):
			}
			if wait.Err() != nil {
				return nil, apierror.Dependency()
			}
			if err := s.confirmVaultReadVersion(wait, kind, item); err != nil {
				return nil, err
			}
			if err := admit(wait, ""); err != nil {
				return nil, err
			}
			values, err = s.vault.transport.Read(wait, scope, target)
			if err != vaultkv.ErrConfigACLNotApplied {
				break
			}
		}
	}
	if err != nil {
		return nil, vaultOperationError(err)
	}
	if len(values) == 0 || !slices.Equal(slices.Sorted(maps.Keys(values)), item.Keys) {
		return nil, apierror.Dependency()
	}
	if err := admit(ctx, ""); err != nil {
		return nil, err
	}
	actorKind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	err = s.vault.repo.AuditVaultRead(ctx, store.VaultReadAudit{
		Address: item.Address, Kind: item.Kind, ItemID: item.ID, RequestID: caller.requestID, Version: item.Version,
		OwnerAccountID: caller.ownerAccount(item.Address.AccountID),
		Actor:          store.Creator{SubjectID: caller.actor.SubjectID, SubjectKind: actorKind, ClientID: caller.actor.ClientID},
	})
	if err != nil {
		return nil, storageError(err)
	}
	if err := admit(ctx, ""); err != nil {
		return nil, err
	}
	if err := s.confirmVaultReadVersion(ctx, kind, item); err != nil {
		return nil, err
	}
	return values, nil
}

func (s *Service) confirmVaultReadVersion(ctx context.Context, kind vaultKind, item store.VaultItem) error {
	version := item.Version
	if kind.name == "config" {
		version = 0
	}
	current, err := s.readScopedVaultItem(ctx, item, version)
	if err != nil {
		return err
	}
	if current.Version != item.Version || current.Path != item.Path || !slices.Equal(current.Keys, item.Keys) {
		return apierror.Dependency()
	}
	return nil
}

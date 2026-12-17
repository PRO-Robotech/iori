// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// BindingAuthority confirms the current registration and immutable metadata of
// each binding. It checks the exact source, version, field and Environment for
// this actor. It may partition the batch by trusted owner. It must not read or
// return application values. A false result means a definitive denial, absence
// or mismatch. An uncertain answer fails the attempt with an error.
type BindingAuthority interface {
	CheckBindings(context.Context, access.Actor, []BindingQuery) ([]BindingResult, error)
}

type BindingQuery struct {
	Address                         store.Address
	RPC, ComponentID, Kind, EnvName string
	SourceID, Version, Key          string
}

type BindingResult struct {
	Query     BindingQuery
	Available bool
}

func (s *Service) WithBindingReferences(authority BindingAuthority) (*Service, error) {
	if authority == nil {
		return nil, errors.New("binding references require a metadata authority")
	}
	enabled := *s
	enabled.bindings = authority
	return &enabled, nil
}

func (s *Service) checkBindingReferences(ctx context.Context, actor access.Actor, address store.Address,
	input *ioriv1.ApplicationSpec, rpc, prefix string) error {
	var queries []BindingQuery
	fields := make(map[BindingQuery]string)
	checked := make(map[string]struct{})
	var pending <-chan error
	var previous BindingQuery
	finish := func(later error) error {
		if pending == nil {
			return later
		}
		earlier := <-pending
		pending = nil
		// A confirmed authentication failure must prevent receipt recovery.
		if earlier != nil && status.Code(later) != codes.Unauthenticated {
			return earlier
		}
		return later
	}
	// Normalization validates each reference without changing any of its
	// fields. Use the original order to report the exact input index.
	for i, component := range input.GetComponents() {
		for j, binding := range component.GetBindings() {
			query := BindingQuery{
				Address: address, RPC: rpc, ComponentID: component.GetComponentId(),
				Kind: binding.GetKind(), EnvName: binding.GetEnvName(), SourceID: binding.GetRef().GetId(),
				Version: binding.GetRef().GetVersion(), Key: binding.GetKey(),
			}
			field := fmt.Sprintf("%s/components/%d/bindings/%d", prefix, i, j)
			stored := s.vault != nil && (query.Kind == "secret" || query.Kind == "config")
			if stored && pending != nil && previous.Kind == query.Kind && previous.SourceID == query.SourceID {
				if err := finish(nil); err != nil {
					return err
				}
			}
			available, err := s.authorizeBinding(ctx, actor, query, checked)
			if err != nil {
				return finish(err)
			}
			if !available {
				return finish(bindingUnavailable(field))
			}
			if stored {
				// Overlap at most two independently authorized resource checks.
				// The caller joins both before starting another pair or returning.
				if pending == nil {
					result := make(chan error, 1)
					pending, previous = result, query
					go func() {
						result <- s.checkStoredVaultBinding(ctx, actor, query, field)
					}()
					continue
				}
				if err := finish(s.checkStoredVaultBinding(ctx, actor, query, field)); err != nil {
					return err
				}
				continue
			}
			if s.bindings == nil {
				return finish(apierror.DependencyFor(apierror.SourceDatabaseResolver, nil))
			}
			queries = append(queries, query)
			fields[query] = field
		}
	}
	if err := finish(nil); err != nil {
		return err
	}
	if len(queries) == 0 {
		return nil
	}
	results, err := s.bindings.CheckBindings(ctx, actor, slices.Clone(queries))
	if err != nil {
		if ctx.Err() != nil {
			return authorityError(err)
		}
		return authorityErrorFrom(err, apierror.SourceDatabaseResolver)
	}
	if ctx.Err() != nil {
		return apierror.Dependency()
	}
	if len(results) != len(fields) {
		return apierror.DependencyFor(apierror.SourceDatabaseResolver, nil)
	}
	availability := make(map[BindingQuery]bool, len(results))
	for _, result := range results {
		_, known := fields[result.Query]
		_, repeated := availability[result.Query]
		if !known || repeated {
			return apierror.DependencyFor(apierror.SourceDatabaseResolver, nil)
		}
		availability[result.Query] = result.Available
	}
	for _, query := range queries {
		if !availability[query] {
			return bindingUnavailable(fields[query])
		}
	}
	return nil
}

func (s *Service) checkStoredVaultBinding(ctx context.Context, actor access.Actor, query BindingQuery, field string) error {
	version, err := strconv.ParseInt(query.Version, 10, 64)
	if err != nil || version < 1 || strconv.FormatInt(version, 10) != query.Version {
		return apierror.Dependency()
	}
	item, err := s.vault.repo.ReadVaultItem(ctx, query.Address, query.Kind, query.SourceID, version)
	if errors.Is(err, store.ErrNotFound) {
		return bindingUnavailable(field)
	}
	if err != nil {
		return storageError(err)
	}
	if item == nil || item.DeletedAt != nil || !slices.Contains(item.Keys, query.Key) {
		return bindingUnavailable(field)
	}
	if item.Address != query.Address || item.Kind != query.Kind || item.ID != query.SourceID || item.Version != version {
		return apierror.Dependency()
	}
	registration, err := s.vaultRegistration(ctx, *item)
	if err != nil {
		return err
	}
	if registration != VaultRegistered {
		return bindingUnavailable(field)
	}
	source, err := parseVaultSourceVersion(item.SourceVersion)
	if err != nil {
		return err
	}
	target := vaultTarget(item.Address, item.Kind, item.ID, item.Version)
	path, err := s.vault.transport.Path(target)
	if err != nil || path == "" || path != item.Path {
		return apierror.Dependency()
	}
	available, err := s.vault.transport.HasKey(ctx, vaultkv.Access{Actor: actor, RPC: query.RPC, RegistrationSourceVersion: source}, target, query.Key)
	if errors.Is(err, vaultkv.ErrPermissionDenied) || errors.Is(err, vaultkv.ErrNotFound) {
		return bindingUnavailable(field)
	}
	if err != nil {
		return vaultOperationError(err)
	}
	if !available {
		return bindingUnavailable(field)
	}
	return nil
}

func (s *Service) authorizeBinding(ctx context.Context, actor access.Actor, query BindingQuery, checked map[string]struct{}) (bool, error) {
	var object, relation string
	switch query.Kind {
	case "secret":
		object, relation = "iori_secret:"+query.SourceID, "v_usesecret"
	case "config":
		object, relation = "iori_config:"+query.SourceID, "v_useconfig"
	case "database":
		// The configured database owner controls use of its own references.
		return true, nil
	default:
		return false, apierror.Dependency()
	}
	if _, ok := checked[object]; ok {
		return true, nil
	}
	allowed, err := s.authority.Check(ctx, actor, object, relation)
	if err != nil {
		return false, authorityError(err)
	}
	if allowed {
		checked[object] = struct{}{}
	}
	return allowed, nil
}

func bindingUnavailable(field string) error {
	return apierror.Field(codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET", field, "NOT_AVAILABLE", "binding is unavailable for this environment")
}

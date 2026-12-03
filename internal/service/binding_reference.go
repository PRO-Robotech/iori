// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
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
	// Normalization validates each reference without changing any of its
	// fields. Use the original order to report the exact input index.
	for i, component := range input.GetComponents() {
		for j, binding := range component.GetBindings() {
			if s.bindings == nil {
				return apierror.Dependency()
			}
			query := BindingQuery{
				Address: address, RPC: rpc, ComponentID: component.GetComponentId(),
				Kind: binding.GetKind(), EnvName: binding.GetEnvName(), SourceID: binding.GetRef().GetId(),
				Version: binding.GetRef().GetVersion(), Key: binding.GetKey(),
			}
			field := fmt.Sprintf("%s/components/%d/bindings/%d", prefix, i, j)
			available, err := s.authorizeBinding(ctx, actor, query, checked)
			if err != nil {
				return err
			}
			if !available {
				return bindingUnavailable(field)
			}
			queries = append(queries, query)
			fields[query] = field
		}
	}
	if len(queries) == 0 {
		return nil
	}
	results, err := s.bindings.CheckBindings(ctx, actor, slices.Clone(queries))
	if err != nil {
		return authorityError(err)
	}
	if ctx.Err() != nil || len(results) != len(fields) {
		return apierror.Dependency()
	}
	availability := make(map[BindingQuery]bool, len(results))
	for _, result := range results {
		_, known := fields[result.Query]
		_, repeated := availability[result.Query]
		if !known || repeated {
			return apierror.Dependency()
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

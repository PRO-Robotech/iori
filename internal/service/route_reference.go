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

// RouteAuthority checks the verified actor's use of exact route versions in
// the requested environment using metadata only. An available result must
// match its query. An unavailable result is a definitive denial or absence.
// A rejected original actor or an uncertain decision returns an error.
type RouteAuthority interface {
	CheckRoutes(context.Context, access.Actor, []RouteQuery) ([]RouteResult, error)
}

type RouteQuery struct {
	Address                                 store.Address
	RPC, ComponentID, RouteID, RouteVersion string
}

type RouteResult struct {
	Query                           RouteQuery
	Available, HTTPS, WebCompatible bool
}

// WithRouteReferences attaches the route metadata authority to a service copy.
// New writes still use the SpecRules selected at construction.
func (s *Service) WithRouteReferences(authority RouteAuthority) (*Service, error) {
	if authority == nil {
		return nil, errors.New("route references require a route authority")
	}
	enabled := *s
	enabled.routes = authority
	return &enabled, nil
}

func (s *Service) checkRouteReferences(ctx context.Context, actor access.Actor, address store.Address, input, normalized *ioriv1.ApplicationSpec, rpc, prefix string) error {
	var queries []RouteQuery
	for _, component := range normalized.GetComponents() {
		if route := component.GetRoute(); route != nil {
			queries = append(queries, RouteQuery{Address: address, RPC: rpc, ComponentID: component.GetComponentId(),
				RouteID: route.GetId(), RouteVersion: route.GetVersion()})
		}
	}
	if len(queries) == 0 {
		return nil
	}
	if s.routes == nil {
		return apierror.DependencyFor(apierror.SourceRouteResolver, nil)
	}
	results, err := s.routes.CheckRoutes(ctx, actor, slices.Clone(queries))
	if ctx.Err() != nil {
		// Preserve a diagnosed outage without turning an expired attempt into
		// a definitive rejection of the caller's credential.
		source := apierror.SourceOf(err)
		if source == "" {
			source = apierror.SourceRouteResolver
		}
		return apierror.DependencyFor(source, nil)
	}
	if err != nil {
		return authorityErrorFrom(err, apierror.SourceRouteResolver)
	}
	if len(results) != len(queries) {
		return apierror.DependencyFor(apierror.SourceRouteResolver, nil)
	}
	byQuery := make(map[RouteQuery]RouteResult, len(results))
	for _, result := range results {
		if _, duplicate := byQuery[result.Query]; duplicate {
			return apierror.DependencyFor(apierror.SourceRouteResolver, nil)
		}
		byQuery[result.Query] = result
	}
	for _, query := range queries {
		if _, found := byQuery[query]; !found {
			return apierror.DependencyFor(apierror.SourceRouteResolver, nil)
		}
	}
	for _, query := range queries {
		result := byQuery[query]
		if !result.Available || !result.HTTPS || !result.WebCompatible {
			for index, original := range input.GetComponents() {
				if original.GetComponentId() == query.ComponentID {
					return apierror.Field(codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET",
						fmt.Sprintf("%s/components/%d/route", prefix, index), "NOT_AVAILABLE", "route is unavailable for this environment")
				}
			}
			return apierror.Dependency()
		}
	}
	return nil
}

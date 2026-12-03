// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// RouteAuthority checks the verified actor's use of the exact route version in
// the requested environment using metadata only. A true result must include a
// snapshot matching the query. A false result with nil error is a definitive
// denial or absence. ErrUnauthenticated reports a rejected original actor.
// An unavailable or uncertain decision returns a dependency error.
type RouteAuthority interface {
	CheckRoute(context.Context, access.Actor, RouteQuery) (RouteSnapshot, bool, error)
}

type RouteQuery struct {
	Address                            store.Address
	ComponentID, RouteID, RouteVersion string
}

type RouteSnapshot struct {
	Address                            store.Address
	ComponentID, RouteID, RouteVersion string
	HTTPS, WebCompatible               bool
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

func (s *Service) checkRouteReferences(ctx context.Context, actor access.Actor, address store.Address, input, normalized *ioriv1.ApplicationSpec, prefix string) error {
	for _, component := range normalized.GetComponents() {
		route := component.GetRoute()
		if route == nil {
			continue
		}
		if s.routes == nil {
			return apierror.Dependency()
		}
		query := RouteQuery{Address: address, ComponentID: component.GetComponentId(), RouteID: route.GetId(), RouteVersion: route.GetVersion()}
		snapshot, available, err := s.routes.CheckRoute(ctx, actor, query)
		if ctx.Err() != nil {
			return apierror.Dependency()
		}
		if err != nil {
			return authorityError(err)
		}
		if available && (snapshot.Address != query.Address || snapshot.ComponentID != query.ComponentID ||
			snapshot.RouteID != query.RouteID || snapshot.RouteVersion != query.RouteVersion) {
			return apierror.Dependency()
		}
		if !available || !snapshot.HTTPS || !snapshot.WebCompatible {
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

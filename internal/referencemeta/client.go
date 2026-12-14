// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package referencemeta проверяет метаданные ссылок у настроенных владельцев.
package referencemeta

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	RoutePath    = "/v1/check-route-references"
	DatabasePath = "/v1/check-database-bindings"

	maxRouteItems   = 32
	maxBindingItems = 32 * 32
	maxPacketBytes  = 1 << 20
	defaultTimeout  = 3 * time.Second
	maxTimeout      = 5 * time.Second
)

var (
	errInvalidConfig   = errors.New("invalid reference metadata authority configuration")
	errInvalidResponse = errors.New("invalid reference metadata authority response")
	installationID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	opaqueID           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	applicationID      = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentID      = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	componentID        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	envName            = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// ActorVerifier повторно проверяет исходное удостоверение текущей попытки.
type ActorVerifier interface {
	Revalidate(context.Context, access.Actor) error
}

type RouteClient struct{ owner }
type DatabaseClient struct{ owner }

type owner struct {
	installation string
	verifier     ActorVerifier
	transport    *ownerhttp.Client
	timeout      time.Duration
}

var _ service.RouteAuthority = (*RouteClient)(nil)
var _ service.BindingAuthority = (*DatabaseClient)(nil)

func NewRoutes(installation string, cfg ownerhttp.Config, verifier ActorVerifier) (*RouteClient, error) {
	configured, err := newOwner(installation, cfg, RoutePath, verifier)
	if err != nil {
		return nil, err
	}
	return &RouteClient{configured}, nil
}

func NewDatabases(installation string, cfg ownerhttp.Config, verifier ActorVerifier) (*DatabaseClient, error) {
	configured, err := newOwner(installation, cfg, DatabasePath, verifier)
	if err != nil {
		return nil, err
	}
	return &DatabaseClient{configured}, nil
}

func newOwner(installation string, cfg ownerhttp.Config, endpoint string, verifier ActorVerifier) (owner, error) {
	if !installationID.MatchString(installation) || verifier == nil || (cfg.Path != "" && cfg.Path != endpoint) ||
		cfg.Timeout < 0 || cfg.Timeout > maxTimeout || cfg.RequestLimit < 0 || cfg.RequestLimit > maxPacketBytes ||
		cfg.ResponseLimit < 0 || cfg.ResponseLimit > maxPacketBytes {
		return owner{}, errInvalidConfig
	}
	cfg.Path = endpoint
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.RequestLimit == 0 {
		cfg.RequestLimit = maxPacketBytes
	}
	if cfg.ResponseLimit == 0 {
		cfg.ResponseLimit = maxPacketBytes
	}
	transport, err := ownerhttp.New(cfg)
	if err != nil {
		return owner{}, errInvalidConfig
	}
	return owner{installation: installation, verifier: verifier, transport: transport, timeout: cfg.Timeout}, nil
}

func (c *RouteClient) CheckRoutes(ctx context.Context, actor access.Actor, queries []service.RouteQuery) ([]service.RouteResult, error) {
	if c == nil || len(queries) == 0 || len(queries) > maxRouteItems {
		return nil, access.ErrUnavailable
	}
	address, rpc := queries[0].Address, queries[0].RPC
	selectors := make([]routeSelector, 0, len(queries))
	for _, query := range queries {
		if query.Address != address || query.RPC != rpc || !componentID.MatchString(query.ComponentID) ||
			!opaqueID.MatchString(query.RouteID) || !opaqueID.MatchString(query.RouteVersion) {
			return nil, access.ErrUnavailable
		}
		selectors = append(selectors, routeSelector{ComponentID: query.ComponentID, RouteID: query.RouteID, RouteVersion: query.RouteVersion})
	}
	results, err := check(ctx, c.owner, actor, address, rpc, selectors, true)
	if err != nil {
		return nil, err
	}
	resolved := make([]service.RouteResult, len(queries))
	for i, query := range queries {
		resolved[i].Query = query
		if results[i].Result == confirmed {
			resolved[i].Available = true
			resolved[i].HTTPS = *results[i].HTTPS
			resolved[i].WebCompatible = *results[i].WebCompatible
		}
	}
	return resolved, nil
}

func (c *DatabaseClient) CheckBindings(ctx context.Context, actor access.Actor, queries []service.BindingQuery) ([]service.BindingResult, error) {
	if c == nil || len(queries) == 0 || len(queries) > maxBindingItems {
		return nil, access.ErrUnavailable
	}
	address, rpc := queries[0].Address, queries[0].RPC
	selectors := make([]databaseSelector, 0, len(queries))
	for _, query := range queries {
		if query.Address != address || query.RPC != rpc || query.Kind != "database" || !componentID.MatchString(query.ComponentID) ||
			!envName.MatchString(query.EnvName) || !opaqueID.MatchString(query.SourceID) || !opaqueID.MatchString(query.Version) ||
			!opaqueID.MatchString(query.Key) {
			return nil, access.ErrUnavailable
		}
		selectors = append(selectors, databaseSelector{ComponentID: query.ComponentID, Kind: query.Kind, EnvName: query.EnvName,
			SourceID: query.SourceID, Version: query.Version, Key: query.Key})
	}
	results, err := check(ctx, c.owner, actor, address, rpc, selectors, false)
	if err != nil {
		return nil, err
	}
	resolved := make([]service.BindingResult, len(queries))
	for i, query := range queries {
		resolved[i] = service.BindingResult{Query: query, Available: results[i].Result == confirmed}
	}
	return resolved, nil
}

func check[S selector](ctx context.Context, authority owner, actor access.Actor, address store.Address, rpc string,
	values []S, route bool) ([]wireResult[S], error) {
	if authority.transport == nil || !validAddress(address) || !validRPC(rpc) {
		return nil, access.ErrUnavailable
	}
	ctx, stop := context.WithTimeout(ctx, authority.timeout)
	defer stop()
	requestID, err := uuid.NewRandom()
	if err != nil {
		return nil, access.ErrUnavailable
	}
	request := wireRequest[S]{
		Version: wireVersion, RequestID: requestID.String(), Scope: wireScope{
			InstallationID: authority.installation, Address: wireAddress(address), RPC: rpc,
			Actor: wireActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
				ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt.UTC().Format(time.RFC3339)},
		},
		Items: make([]wireItem[S], len(values)),
	}
	position := make(map[string]int, len(values))
	for i, value := range values {
		item, err := makeWireItem(value)
		if err != nil {
			return nil, access.ErrUnavailable
		}
		if _, repeated := position[item.ItemID]; repeated {
			return nil, access.ErrUnavailable
		}
		request.Items[i], position[item.ItemID] = item, i
	}
	body, err := json.Marshal(request)
	if err != nil || ctx.Err() != nil {
		return nil, access.ErrUnavailable
	}
	if err := authority.revalidate(ctx, actor); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, access.ErrUnavailable
	}
	source := apierror.SourceDatabaseResolver
	if route {
		source = apierror.SourceRouteResolver
	}
	raw, err := authority.transport.Post(ctx, body)
	if errors.Is(err, ownerhttp.ErrInvalidResponse) && ctx.Err() == nil {
		return nil, apierror.DependencyFor(source, errInvalidResponse)
	}
	if err != nil {
		return nil, apierror.DependencyFor(source, access.ErrUnavailable)
	}
	if ctx.Err() != nil {
		return nil, access.ErrUnavailable
	}
	defer clear(raw)
	response, err := decodeResponse[S](raw)
	if err != nil || response.Version != request.Version || response.RequestID != request.RequestID ||
		response.Scope != request.Scope || len(response.Items) != len(request.Items) {
		return nil, errInvalidResponse
	}
	results, hasConfirmed, err := matchResults(request.Items, position, response.Items, route)
	if err != nil {
		return nil, err
	}
	if hasConfirmed {
		if err := authority.revalidate(ctx, actor); err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, access.ErrUnavailable
	}
	return results, nil
}

func matchResults[S selector](items []wireItem[S], position map[string]int, results []wireResult[S], route bool) ([]wireResult[S], bool, error) {
	ordered := make([]wireResult[S], len(items))
	var hasConfirmed, rejected, uncertain bool
	for _, result := range results {
		index, found := position[result.ItemID]
		if !found || items[index] != result.wireItem || ordered[index].Result != "" {
			return nil, false, errInvalidResponse
		}
		if route && result.Result == confirmed {
			if result.HTTPS == nil || result.WebCompatible == nil {
				return nil, false, errInvalidResponse
			}
		} else if result.HTTPS != nil || result.WebCompatible != nil {
			return nil, false, errInvalidResponse
		}
		switch result.Result {
		case confirmed:
			hasConfirmed = true
		case missingOrMismatch:
		case actorUnauthenticated:
			rejected = true
		case unavailable:
			uncertain = true
		default:
			return nil, false, errInvalidResponse
		}
		ordered[index] = result
	}
	if rejected {
		return nil, false, access.ErrUnauthenticated
	}
	if uncertain {
		return nil, false, access.ErrUnavailable
	}
	return ordered, hasConfirmed, nil
}

func (c owner) revalidate(ctx context.Context, actor access.Actor) error {
	if ctx.Err() != nil {
		return access.ErrUnavailable
	}
	if !validActor(actor) || !time.Now().Before(actor.ExpiresAt) {
		return access.ErrUnauthenticated
	}
	err := c.verifier.Revalidate(ctx, actor)
	switch {
	case ctx.Err() != nil:
		if source := apierror.SourceOf(err); source != "" {
			return apierror.DependencyFor(source, access.ErrUnavailable)
		}
		return access.ErrUnavailable
	case errors.Is(err, access.ErrUnauthenticated), !time.Now().Before(actor.ExpiresAt):
		return access.ErrUnauthenticated
	case err != nil:
		return apierror.DependencyFor(apierror.SourceKaname, access.ErrUnavailable)
	default:
		return nil
	}
}

func validActor(actor access.Actor) bool {
	kind, id, _ := strings.Cut(actor.SubjectID, ":")
	if !opaqueID.MatchString(id) || !opaqueID.MatchString(actor.ClientID) ||
		(actor.AccountID != "" && !opaqueID.MatchString(actor.AccountID)) || actor.ExpiresAt.IsZero() || actor.ExpiresAt.Nanosecond() != 0 {
		return false
	}
	switch kind {
	case "user":
		return actor.Level >= 1 && actor.Level <= 3
	case "service_account":
		return actor.Level == 0 && actor.AccountID != ""
	default:
		return false
	}
}

func validAddress(address store.Address) bool {
	return opaqueID.MatchString(address.AccountID) && opaqueID.MatchString(address.ProjectID) &&
		applicationID.MatchString(address.ApplicationID) && environmentID.MatchString(address.EnvironmentID)
}

func validRPC(rpc string) bool {
	return rpc == ioriv1.EnvironmentService_ValidateSpec_FullMethodName || rpc == ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
}

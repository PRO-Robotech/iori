// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// DatabaseDeclarationEnrollment publishes permission to declare one exact
// binding at one component's environment variable in the configured Scope.
// The owner accepts it from trusted operator configuration only.
type DatabaseDeclarationEnrollment struct {
	ComponentID string `json:"componentId"`
	EnvName     string `json:"envName"`
	SourceID    string `json:"sourceId"`
	Version     string `json:"version"`
	Key         string `json:"key"`
}

type DatabaseDeclarationIAMConfig struct {
	Scope       Scope
	Peers       []referencemeta.DatabaseOwnerPeer
	Enrollments []DatabaseDeclarationEnrollment
	// CheckSubject must perform a fresh, higher-consistency check of the
	// original subject. kanameauthority.EffectReader.CheckSubject implements it.
	CheckSubject func(context.Context, string, string, string) (bool, error)
}

// DatabaseDeclarationIAM decides only declaration permission. Its positive
// decisions must pass through MetadataAuthority's published registry and live
// field observations before the HTTP owner can confirm a binding.
type DatabaseDeclarationIAM struct {
	scope        Scope
	peers        map[referencemeta.DatabaseOwnerPeer]struct{}
	enrollments  map[DatabaseDeclarationEnrollment]struct{}
	checkSubject func(context.Context, string, string, string) (bool, error)
	registered   bool
}

var _ referencemeta.DatabaseDeclarationAuthority = (*DatabaseDeclarationIAM)(nil)

const maxDatabaseDeclarationQueries = 32 * 32

var (
	databaseDeclarationComponent = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	databaseDeclarationEnvName   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// NewDatabaseDeclarationIAM enrolls the declaration-only mTLS identities and
// exact binding permissions for the database metadata reader's Environment.
// Install it as the permission input to MetadataReader.Metadata.
func NewDatabaseDeclarationIAM(cfg DatabaseDeclarationIAMConfig) (*DatabaseDeclarationIAM, error) {
	return newDatabaseDeclarationIAM(cfg, false)
}

func newDatabaseDeclarationIAM(cfg DatabaseDeclarationIAMConfig, registered bool) (*DatabaseDeclarationIAM, error) {
	if !cfg.Scope.valid() || len(cfg.Peers) == 0 || registered != (len(cfg.Enrollments) == 0) || cfg.CheckSubject == nil {
		return nil, ErrInvalid
	}
	peers := make(map[referencemeta.DatabaseOwnerPeer]struct{}, len(cfg.Peers))
	peerURIs := make(map[string]struct{}, len(cfg.Peers))
	peerKeys := make(map[[sha256.Size]byte]struct{}, len(cfg.Peers))
	for _, peer := range cfg.Peers {
		_, duplicateURI := peerURIs[peer.URI]
		_, duplicateKey := peerKeys[peer.SPKISHA256]
		if peer.Role != referencemeta.DatabaseDeclarationRole || !ownerhttp.ValidPeerURI(peer.URI) ||
			peer.SPKISHA256 == ([sha256.Size]byte{}) || duplicateURI || duplicateKey {
			return nil, ErrInvalid
		}
		peerURIs[peer.URI], peerKeys[peer.SPKISHA256], peers[peer] = struct{}{}, struct{}{}, struct{}{}
	}
	enrollments := make(map[DatabaseDeclarationEnrollment]struct{}, len(cfg.Enrollments))
	for _, entry := range cfg.Enrollments {
		if _, duplicate := enrollments[entry]; duplicate || !entry.valid() {
			return nil, ErrInvalid
		}
		enrollments[entry] = struct{}{}
	}
	return &DatabaseDeclarationIAM{scope: cfg.Scope, peers: peers, enrollments: enrollments, checkSubject: cfg.CheckSubject, registered: registered}, nil
}

func (e DatabaseDeclarationEnrollment) valid() bool {
	return databaseDeclarationComponent.MatchString(e.ComponentID) && databaseDeclarationEnvName.MatchString(e.EnvName) &&
		jwsv1.ValidID(e.SourceID) && jwsv1.ValidID(e.Version) && jwsv1.ValidID(e.Key)
}

// CheckDatabaseDeclarations binds the forwarded actor to the pinned peer and
// exact Environment. One subject decision covers the request's Environment and
// RPC. The operator's per-selector enrollment further restricts that decision.
func (a *DatabaseDeclarationIAM) CheckDatabaseDeclarations(ctx context.Context, request referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	if a == nil || a.checkSubject == nil || ctx == nil || ctx.Err() != nil || request.InstallationID != a.scope.InstallationID ||
		len(request.Queries) == 0 || len(request.Queries) > maxDatabaseDeclarationQueries {
		return nil, ErrUnavailable
	}
	if _, enrolled := a.peers[request.Peer]; !enrolled || !validDatabaseDeclarationActor(request.Actor) {
		return nil, ErrUnavailable
	}
	actor := request.Actor
	if !time.Now().Before(actor.ExpiresAt) {
		return nil, access.ErrUnauthenticated
	}
	rpc := request.Queries[0].RPC
	if rpc != ioriv1.EnvironmentService_ValidateSpec_FullMethodName && rpc != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName {
		return nil, ErrUnavailable
	}
	results := make([]service.BindingResult, len(request.Queries))
	seen := make(map[[2]string]struct{}, len(results))
	for i, query := range request.Queries {
		entry := databaseDeclarationEnrollment(query)
		slot := [2]string{entry.ComponentID, entry.EnvName}
		if _, duplicate := seen[slot]; duplicate || query.Address != a.scope.Address || query.Kind != "database" || query.RPC != rpc || !entry.valid() {
			return nil, ErrUnavailable
		}
		seen[slot] = struct{}{}
		results[i].Query = query
	}
	if actor.AccountID != "" && actor.AccountID != a.scope.Address.AccountID {
		return results, nil
	}

	actorCtx, cancel := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancel()
	allowed, err := a.checkSubject(actorCtx, actor.SubjectID, "iori_environment:"+a.scope.Address.EnvironmentID, "v_writespec")
	switch {
	case errors.Is(err, access.ErrUnauthenticated), !time.Now().Before(actor.ExpiresAt):
		return nil, access.ErrUnauthenticated
	case err != nil || actorCtx.Err() != nil:
		return nil, ErrUnavailable
	case !allowed:
		return results, nil
	}
	for i := range results {
		entry := databaseDeclarationEnrollment(results[i].Query)
		if a.registered {
			// The caller still needs an exact, current registration, the
			// WAL-confirmed publication and a live check of this field.
			_, valid := databaseidentity.RegistrationTime(entry.Version)
			results[i].Available = valid && databaseidentity.ValidSourceID(entry.SourceID) && (entry.Key == "dsn" || entry.Key == "ca")
		} else {
			_, results[i].Available = a.enrollments[entry]
		}
	}
	return results, nil
}

func databaseDeclarationEnrollment(query service.BindingQuery) DatabaseDeclarationEnrollment {
	return DatabaseDeclarationEnrollment{ComponentID: query.ComponentID, EnvName: query.EnvName,
		SourceID: query.SourceID, Version: query.Version, Key: query.Key}
}

func validDatabaseDeclarationActor(actor referencemeta.DatabaseDeclarationActor) bool {
	kind, id, _ := strings.Cut(actor.SubjectID, ":")
	if !jwsv1.ValidID(id) || !jwsv1.ValidID(actor.ClientID) || (actor.AccountID != "" && !jwsv1.ValidID(actor.AccountID)) ||
		actor.ExpiresAt.IsZero() || actor.ExpiresAt.Nanosecond() != 0 {
		return false
	}
	switch kind {
	case "user":
		return actor.ACRLevel >= 1 && actor.ACRLevel <= 3
	case "service_account":
		return actor.ACRLevel == 0 && actor.AccountID != ""
	default:
		return false
	}
}

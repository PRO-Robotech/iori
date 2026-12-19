// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	databaseOfferVersion = 3
	databaseOfferTTL     = 3 * time.Second
	databaseOfferMax     = 4 << 10
)

// DatabaseOfferCheck binds provider availability to a confirmed Environment
// and the original caller on the enrolled declaration transport.
type DatabaseOfferCheck struct {
	InstallationID     string
	Peer               DatabaseOwnerPeer
	Actor              DatabaseDeclarationActor
	Address            store.Address
	EnvironmentVersion time.Time
	RPC, Class         string
}

type DatabaseOfferObservation struct {
	Available bool
	ExpiresAt time.Time
}

// DatabaseOfferAuthority checks live routing and readiness of the installed
// provider, including the D5/D6 binding path, for this exact Environment and
// class. It rechecks writespec and requestdatabase for the original actor.
// Available=false with no error means a definitive denial or absence. A
// positive result must have a current expiry no later than the actor expiry.
type DatabaseOfferAuthority interface {
	CheckDatabaseOffer(context.Context, DatabaseOfferCheck) (DatabaseOfferObservation, error)
}

type databaseOfferRequest struct {
	Version            int       `json:"version"`
	RequestID          string    `json:"requestId"`
	Scope              wireScope `json:"scope"`
	Class              string    `json:"class"`
	EnvironmentVersion string    `json:"environmentVersion"`
}

type databaseOfferReply struct {
	databaseOfferRequest
	Result    string     `json:"result"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// CheckDatabaseOffer uses the same pinned TLS declaration owner as the binding
// metadata check. A zero expiry is a confirmed absence or denial.
func (c *DatabaseClient) CheckDatabaseOffer(ctx context.Context, actor access.Actor, address store.Address, environmentVersion time.Time, rpc, class string) (time.Time, error) {
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil || !validDatabaseOfferAddress(address) || !registrationversion.Valid(environmentVersion) || !validRPC(rpc) ||
		class != spec.DatabaseClassPostgresSmall {
		return time.Time{}, access.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if err := c.revalidate(ctx, actor); err != nil {
		return time.Time{}, err
	}
	if actor.AccountID != "" && actor.AccountID != address.AccountID {
		return time.Time{}, nil
	}
	challenge, err := uuid.NewRandom()
	if err != nil {
		return time.Time{}, access.ErrUnavailable
	}
	request := databaseOfferRequest{Version: databaseOfferVersion, RequestID: challenge.String(), Class: class,
		EnvironmentVersion: registrationversion.Format(environmentVersion), Scope: wireScope{
			InstallationID: c.installation, Address: wireAddress(address), RPC: rpc, Actor: wireActor{
				SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
				ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt.UTC().Format(time.RFC3339),
			},
		}}
	body, err := encodeDatabaseWorkload(request)
	if err != nil || ctx.Err() != nil {
		return time.Time{}, access.ErrUnavailable
	}
	raw, err := c.transport.Post(ctx, body)
	if err != nil || ctx.Err() != nil {
		return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
	}
	defer clear(raw)
	var reply databaseOfferReply
	if len(raw) > databaseOfferMax || !jwsv1.DecodeCanonical(raw, &reply) || reply.databaseOfferRequest != request {
		return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, errInvalidResponse)
	}
	if reply.ExpiresAt == nil {
		switch reply.Result {
		case missingOrMismatch:
			return time.Time{}, nil
		case actorUnauthenticated:
			return time.Time{}, access.ErrUnauthenticated
		case unavailable:
			return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
		}
	}
	now := time.Now()
	if reply.Result != confirmed || reply.ExpiresAt == nil || reply.ExpiresAt.Location() != time.UTC ||
		reply.ExpiresAt.After(actor.ExpiresAt) || reply.ExpiresAt.After(now.Add(databaseOfferTTL)) || !now.Before(*reply.ExpiresAt) {
		return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, errInvalidResponse)
	}
	if err := c.revalidate(ctx, actor); err != nil {
		return time.Time{}, err
	}
	if !time.Now().Before(*reply.ExpiresAt) {
		return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
	}
	return *reply.ExpiresAt, nil
}

// tryServeDatabaseOffer handles only the disjoint canonical v3 shape. Other
// request bodies go through the original strict v1 declaration decoder.
func (h *databaseOwnerHandler) tryServeDatabaseOffer(ctx context.Context, w http.ResponseWriter, r *http.Request,
	peer DatabaseOwnerPeer, raw []byte,
) bool {
	var request databaseOfferRequest
	if len(raw) > databaseOfferMax || !jwsv1.DecodeCanonical(raw, &request) || request.Version != databaseOfferVersion {
		return false
	}
	version, valid := registrationversion.Parse(request.EnvironmentVersion)
	scope, pinned := request.Scope, h.config.InstallationID
	address, a := store.Address(scope.Address), scope.Actor
	expiry, err := time.Parse(time.RFC3339, a.ExpiresAt)
	actor := access.Actor{SubjectID: a.SubjectID, ClientID: a.ClientID, AccountID: a.AccountID, Level: a.ACRLevel, ExpiresAt: expiry}
	if !valid || err != nil || expiry.UTC().Format(time.RFC3339) != a.ExpiresAt || scope.InstallationID != pinned ||
		!validDatabaseOfferAddress(address) || !validRPC(scope.RPC) || !jwsv1.ValidJTI(request.RequestID) || !validActor(actor) ||
		(a.AccountID != "" && a.AccountID != address.AccountID) || request.Class != spec.DatabaseClassPostgresSmall {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	reply := databaseOfferReply{databaseOfferRequest: request, Result: unavailable}
	now := time.Now().UTC()
	if !now.Before(expiry) {
		reply.Result = actorUnauthenticated
	} else if h.config.Offers != nil {
		observation, err := h.config.Offers.CheckDatabaseOffer(ctx, DatabaseOfferCheck{
			InstallationID: pinned, Peer: peer, Address: address, EnvironmentVersion: version, RPC: scope.RPC, Class: request.Class,
			Actor: DatabaseDeclarationActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
				ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt},
		})
		switch {
		case errors.Is(err, access.ErrUnauthenticated):
			reply.Result = actorUnauthenticated
		case err != nil || ctx.Err() != nil:
		case !observation.Available:
			reply.Result = missingOrMismatch
		case observation.ExpiresAt.After(now) && !observation.ExpiresAt.After(expiry):
			until := minTime(observation.ExpiresAt.UTC(), now.Add(databaseOfferTTL))
			reply.Result, reply.ExpiresAt = confirmed, &until
		}
	}
	body, err := encodeDatabaseWorkload(reply)
	if err != nil || len(body) > databaseOfferMax {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	var expiryCheck time.Time
	if reply.ExpiresAt != nil {
		expiryCheck = *reply.ExpiresAt
	}
	h.writeReply(ctx, w, r, body, expiryCheck)
	return true
}

func validDatabaseOfferAddress(address store.Address) bool {
	return ids.IsValid(address.AccountID, "acc") && ids.IsValid(address.ProjectID, "prj") &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

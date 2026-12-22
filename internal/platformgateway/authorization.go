// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
)

type authorizationOutcome uint8

const (
	permissionConfirmed authorizationOutcome = iota + 1
	visibilityOnly
	decisionDeferred
)

// Authorization is the in-process result of a protected route check. Its zero
// value denies forwarding. Only permissionConfirmed carries an exact grant.
type Authorization struct {
	target  authorizationTarget
	outcome authorizationOutcome
	grant   authorizationGrant
}

// The local request ID binds the result to one call, including routes whose
// scope came from the body. The query digest binds the requested variant
// without retaining raw query values. Neither field is sent to the backend.
type authorizationTarget struct {
	backend                                Backend
	route, host, method, path, requestID   string
	queryDigest                            [sha256.Size]byte
	registrationClaim, workloadGrantLookup bool
}

// resource is the object checked by Kaname. A route can name a child in its
// path while Kaname checks permission on its claimed parent.
type authorizationGrant struct {
	subjectID, clientID, accountID, directAudience string
	level                                          int
	resource, action                               string
	expiresAt                                      time.Time
}

type confirmedAuthorization struct {
	target authorizationTarget
	grant  authorizationGrant
}

func authorizationTargetFor(ctx context.Context, route Route, r *http.Request) authorizationTarget {
	return authorizationTarget{
		backend: route.Backend, route: route.Name, host: r.Host, method: r.Method, path: r.URL.Path,
		requestID: access.TraceIDFromContext(ctx), queryDigest: sha256.Sum256([]byte(r.URL.RawQuery)),
		registrationClaim: route.registrationClaim, workloadGrantLookup: route.workloadGrant != nil,
	}
}

func (a Authorization) confirmed() (confirmedAuthorization, bool) {
	if a.outcome != permissionConfirmed || a.target.requestID == "" || a.grant.subjectID == "" ||
		a.grant.clientID == "" || a.grant.resource == "" || a.grant.action == "" ||
		a.grant.level < 1 || !time.Now().Before(a.grant.expiresAt) {
		return confirmedAuthorization{}, false
	}
	return confirmedAuthorization{target: a.target, grant: a.grant}, true
}

func (a Authorization) admits(target authorizationTarget) bool {
	if target.requestID == "" || a.target != target {
		return false
	}
	switch a.outcome {
	case permissionConfirmed:
		_, ok := a.confirmed()
		return ok
	case visibilityOnly, decisionDeferred:
		return true
	default:
		return false
	}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package routeledger records pool changes and request dispatches at a managed
// edge. The route owner supplies authenticated control and relay decisions.
package routeledger

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	ErrInvalid        = errors.New("invalid route ledger request")
	ErrUnavailable    = errors.New("route ledger unavailable")
	ErrStale          = errors.New("route fence has changed")
	ErrConflict       = errors.New("route ledger entry conflicts")
	ErrNoBackend      = errors.New("route has no accepting backend")
	ErrDrainRequired  = errors.New("route switch would exceed the destination limit")
	ErrRequestMissing = errors.New("request was not admitted on the verified ledger")
)

const maxDestinations = 100

var (
	installationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	idPattern           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	applicationPattern  = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentPattern  = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	digestPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Scope identifies one configured HTTPS route binding. All ingress replicas
// serving that binding must share its ledger and use Admit before dispatch.
type Scope struct {
	InstallationID, TargetID, RouteID, RouteVersion string
	Address                                         store.Address
}

func (s Scope) Valid() bool {
	return installationPattern.MatchString(s.InstallationID) && idPattern.MatchString(s.TargetID) &&
		idPattern.MatchString(s.RouteID) && idPattern.MatchString(s.RouteVersion) &&
		idPattern.MatchString(s.Address.AccountID) && idPattern.MatchString(s.Address.ProjectID) &&
		applicationPattern.MatchString(s.Address.ApplicationID) && environmentPattern.MatchString(s.Address.EnvironmentID)
}

type Fence struct {
	Generation, Revision        int64
	TargetsDigest, ControllerID string
}

func (f Fence) valid() bool {
	return f.Generation > 0 && f.Revision >= 0 && digestPattern.MatchString(f.TargetsDigest) && idPattern.MatchString(f.ControllerID)
}

// OpeningPermit comes from the route owner's verifier of the active assignment
// and complete signed barrier. It is used only for the closed-to-open transition.
type OpeningPermit struct {
	Scope         Scope
	Fence         Fence
	ExpiresAt     time.Time
	BarrierDigest string
}

func (p OpeningPermit) validFor(scope Scope, fence Fence) bool {
	return p.Scope == scope && p.Fence == fence && p.ExpiresAt.Unix() > 0 && digestPattern.MatchString(p.BarrierDigest)
}

type FenceState struct {
	Fence             Fence
	Open              bool
	EdgeVersion       int64
	RemovedAtRevision int64
}

type Backend = statusevidence.Backend

type Claim struct {
	Scope       Scope
	Fence       Fence
	EdgeVersion int64
	RequestID   string
	Backend     Backend
}

type RecordedClaim struct {
	Claim
	Completed bool
}

func (c Claim) valid(scope Scope) bool {
	return c.Scope == scope && c.Fence.valid() && c.EdgeVersion > 0 && idPattern.MatchString(c.RequestID) && validBackend(c.Backend)
}

type Destination struct {
	Backend   Backend
	Accepting bool
	InFlight  int64
}

type Snapshot struct {
	FenceState
	Destinations []Destination
	MeasuredAt   time.Time
}

func validBackend(b Backend) bool {
	return idPattern.MatchString(b.ClusterID) && idPattern.MatchString(b.NamespaceUID) && idPattern.MatchString(b.PodUID)
}

func compareBackends(a, b Backend) int {
	return cmp.Or(cmp.Compare(a.ClusterID, b.ClusterID), cmp.Compare(a.NamespaceUID, b.NamespaceUID), cmp.Compare(a.PodUID, b.PodUID))
}

func canonicalPool(backends []Backend) ([]Backend, bool) {
	if backends == nil || len(backends) > maxDestinations {
		return nil, false
	}
	pool := slices.Clone(backends)
	slices.SortFunc(pool, compareBackends)
	for i, backend := range pool {
		if !validBackend(backend) || (i > 0 && backend == pool[i-1]) {
			return nil, false
		}
	}
	return pool, true
}

func hashedJSON(domain string, value any) (string, []byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256(append([]byte(domain+"\x00"), body...))
	return "sha256:" + hex.EncodeToString(digest[:]), body, nil
}

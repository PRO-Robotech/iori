//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const databaseProviderProfilePath = "/internal/iori/v1/database-provider-profile"

type databaseProviderProfileRead func(context.Context, DatabaseProviderSelection) (databaseProviderProfile, error)

type databaseProviderProfile struct {
	ProviderNamespaceUID string                             `json:"providerNamespaceUid"`
	Enrollment           databaseidentity.OpenBaoEnrollment `json:"enrollment"`
	ValidUntil           time.Time                          `json:"validUntil"`
}

type databaseProviderProfileRequest struct {
	Version   int                       `json:"version"`
	RequestID string                    `json:"requestId"`
	Selection DatabaseProviderSelection `json:"selection"`
}

type databaseProviderProfileResponse struct {
	Request databaseProviderProfileRequest `json:"request"`
	Profile *databaseProviderProfile       `json:"profile"`
}

func newDatabaseProviderProfileClient(installation string, profile ownerhttp.Config) (databaseProviderProfileRead, error) {
	if !jwsv1.ValidID(installation) || (profile.Path != "" && profile.Path != databaseProviderProfilePath) {
		return nil, dborderowner.ErrInvalid
	}
	profile.Path = databaseProviderProfilePath
	profile.RequestLimit = databaseProviderProbeLimit
	profile.ResponseLimit = databaseProviderProbeLimit
	profile.MinTLSVersion = tls.VersionTLS13
	profile.CancelDialWithRequest = true
	if profile.Timeout == 0 || profile.Timeout > dborderowner.DatabaseProviderProbeLifetime {
		profile.Timeout = dborderowner.DatabaseProviderProbeLifetime
	}
	client, err := ownerhttp.New(profile)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, selection DatabaseProviderSelection) (databaseProviderProfile, error) {
		var empty databaseProviderProfile
		if ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		if !validDatabaseProviderProfileSelection(installation, selection) {
			return empty, dborderowner.ErrInvalid
		}
		ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
		defer cancel()
		id, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		request := databaseProviderProfileRequest{Version: 1, RequestID: id.String(), Selection: selection}
		body, err := json.Marshal(request)
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		raw, err := client.Post(ctx, body)
		var reply databaseProviderProfileResponse
		if err != nil || !decodeDatabaseOwnerPacket(raw, &reply) || reply.Request != request || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		if reply.Profile == nil {
			return empty, dborderowner.ErrNotFound
		}
		now := time.Now()
		if !reply.Profile.validAt(now) || reply.Profile.ValidUntil.After(now.Add(dborderowner.DatabaseProviderProbeLifetime)) {
			return empty, dborderowner.ErrUnavailable
		}
		deadline, _ := ctx.Deadline()
		result := reply.Profile.bounded(deadline)
		if !databaseProviderCurrent(ctx, result.ValidUntil) {
			return empty, dborderowner.ErrUnavailable
		}
		return result, nil
	}, nil
}

func (p databaseProviderProfile) validAt(now time.Time) bool {
	return jwsv1.ValidJTI(p.ProviderNamespaceUID) && p.Enrollment.Valid() && now.Before(p.ValidUntil)
}

func (p databaseProviderProfile) bounded(deadline time.Time) databaseProviderProfile {
	if deadline.Before(p.ValidUntil) {
		p.ValidUntil = deadline
	}
	p.ValidUntil = p.ValidUntil.UTC()
	return p
}

func validDatabaseProviderProfileSelection(installation string, selection DatabaseProviderSelection) bool {
	s := selection.Scope
	v := selection.Vault
	a := s.Address
	origin, err := ioriclient.NormalizeOrigin(v.Origin)
	return s.InstallationID == installation && validDatabaseMetadataScope(s) &&
		jwsv1.ValidID(selection.TargetID) && jwsv1.ValidID(selection.ClusterID) && spec.ValidComponentID(selection.ComponentID) &&
		ids.IsValid(selection.ServiceAccountID, "sva") && ids.IsValid(selection.ClientID, "soc") &&
		selection.AssignmentGeneration > 0 && selection.SpecRevision > 0 && workloaddelivery.ValidMaterialDigest(selection.SpecDigest) &&
		err == nil && origin == v.Origin && v.AuthMode == vaultkv.AuthProtectedOAuth && v.Validate() == nil &&
		v.Namespace == databaseidentity.OpenBaoNamespace(installation, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
}

// databaseProviderDirectoryHandler shares the metadata peer's trust boundary for
// installation-wide offer preflight and exact current profile reads.
func databaseProviderDirectoryHandler(installation string, config NativeDatabaseProviderRuntime, probe dborderowner.DatabaseProviderProbe,
	resolve databaseProviderProfileRead,
) (http.Handler, error) {
	if !jwsv1.ValidID(installation) || !ownerhttp.ValidPeerURI(config.PeerURI) || config.PeerSPKI == ([sha256.Size]byte{}) ||
		probe == nil || resolve == nil {
		return nil, dborderowner.ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		path := r.RequestURI
		if path != databaseProviderProbePath && path != databaseProviderProfilePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !providerProbePeer(config, r.TLS, started) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
			len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
			len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
		if expiry := r.TLS.PeerCertificates[0].NotAfter; expiry.Before(deadline) {
			deadline = expiry
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()

		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, databaseProviderProbeLimit))
		if err != nil || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if ctx.Err() != nil || !providerProbePeer(config, r.TLS, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var reply any
		var status int
		if path == databaseProviderProbePath {
			reply, status = readDatabaseProviderDirectoryProbe(ctx, raw, installation, probe)
		} else {
			reply, status = readDatabaseProviderDirectoryProfile(ctx, raw, installation, resolve)
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}

		body, err := json.Marshal(reply)
		if err != nil || len(body) > databaseProviderProbeLimit || ctx.Err() != nil || !providerProbePeer(config, r.TLS, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}), nil
}

func readDatabaseProviderDirectoryProbe(ctx context.Context, raw []byte, installation string,
	probe dborderowner.DatabaseProviderProbe,
) (databaseProviderProbeResponse, int) {
	var none databaseProviderProbeResponse
	var request databaseProviderProbeRequest
	if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.RequestID) ||
		request.Class == "" || len(request.Class) > 64 || !validDatabaseMetadataScope(request.Scope) {
		return none, http.StatusBadRequest
	}
	if request.Scope.InstallationID != installation {
		return none, http.StatusForbidden
	}
	until, err := probe(ctx, request.Scope, request.Class)
	deadline, _ := ctx.Deadline()
	if err != nil || (!until.IsZero() && (!time.Now().Before(until) || until.After(deadline))) {
		return none, http.StatusServiceUnavailable
	}
	return databaseProviderProbeResponse{Request: request, ValidUntil: until.UTC()}, http.StatusOK
}

func readDatabaseProviderDirectoryProfile(ctx context.Context, raw []byte, installation string, resolve databaseProviderProfileRead,
) (databaseProviderProfileResponse, int) {
	var none databaseProviderProfileResponse
	var request databaseProviderProfileRequest
	if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.RequestID) {
		return none, http.StatusBadRequest
	}
	if request.Selection.Scope.InstallationID != installation {
		return none, http.StatusForbidden
	}
	if !validDatabaseProviderProfileSelection(installation, request.Selection) {
		return none, http.StatusBadRequest
	}
	profile, err := resolve(ctx, request.Selection)
	reply := databaseProviderProfileResponse{Request: request}
	if errors.Is(err, dborderowner.ErrNotFound) {
		// Only the authority can confirm absence for this correlated request.
		return reply, http.StatusOK
	}
	if err != nil || !profile.validAt(time.Now()) {
		return none, http.StatusServiceUnavailable
	}
	deadline, _ := ctx.Deadline()
	profile = profile.bounded(deadline)
	reply.Profile = &profile
	return reply, http.StatusOK
}

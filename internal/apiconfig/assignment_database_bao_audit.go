// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// BindAssignmentDatabaseOpenBaoAudit installs the native audit enrollment
// reader after the assignment supplies the OpenBao origin and generation.
// The live OpenBao check enrolls the same vendor journal as the projection.
func BindAssignmentDatabaseOpenBaoAudit(owner *dborderbridge.NativeOwnerConfig, file string,
	credential dbordereffect.OpenBaoBindingAuditCredentialSource,
) error {
	if owner == nil || owner.OpenBao.ConfirmAuditEnrollment != nil || file != dbordereffect.OpenBaoAuditJournalPath {
		return dborderowner.ErrInvalid
	}
	bao := &owner.OpenBao
	issuer, enrollment, broker := bao.NativeIssuer, bao.Enrollment, bao.Broker
	if !owner.Registry.EnvironmentScoped || !issuer.EnvironmentScoped || !enrollment.EnvironmentScoped ||
		owner.Registry.Scope != issuer.Scope || issuer.Scope != enrollment.Scope || issuer.Scope != broker.Scope ||
		owner.Registry.Vault != issuer.Audit.Vault || issuer.Audit != enrollment.Audit || issuer.Audit != broker.AuditClock.Source ||
		owner.Registry.VaultPathPrefix != issuer.VaultPathPrefix || issuer.VaultPathPrefix != enrollment.VaultPathPrefix ||
		issuer.VaultPathPrefix != broker.VaultPathPrefix ||
		issuer.Generation != enrollment.Generation || issuer.ServerSPKISHA256 != enrollment.ServerSPKISHA256 ||
		issuer.ServerSPKISHA256 != broker.ServerSPKISHA256 {
		return dborderowner.ErrDenied
	}
	audit, err := dbordereffect.NewOpenBaoBindingAuditEnrollment(issuer, file, credential)
	if err != nil {
		return err
	}
	bao.ConfirmAuditEnrollment = audit.Confirm
	return nil
}

type assignmentDatabaseOpenBaoAudit struct {
	Owner          ReadOwner `json:"owner"`
	PeerSPKISHA256 string    `json:"peerSpkiSha256"`
}

type assignmentDatabaseOpenBaoAuditReader struct {
	client    *ownerhttp.Client
	coverage  *ownerhttp.Client
	current   *ownerhttp.Client
	origin    string
	serverKey [sha256.Size]byte
	clientKey [sha256.Size]byte
}

func (cfg *assignmentDatabaseOpenBaoAudit) open(budget time.Duration, claims *controllerEndpointClaims) (*assignmentDatabaseOpenBaoAuditReader, error) {
	if cfg == nil {
		return nil, nil
	}
	serverKey, err := ownerFingerprint(cfg.PeerSPKISHA256)
	if err != nil || serverKey == ([sha256.Size]byte{}) {
		return nil, errors.New("the OpenBao audit projection requires the serving SPKI pin")
	}
	transport, pin, err := loadV2ControllerEndpoint(cfg.Owner, min(budget, dbordereffect.OpenBaoAuditProjectionTimeout))
	if err != nil {
		return nil, errors.New("could not load the OpenBao audit projection transport")
	}
	clientKey := sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo)
	if serverKey == clientKey || pin.PeerURI == pin.ClientURI || !claimControllerEndpoint(pin, claims.origins, claims.identities) {
		return nil, errors.New("the OpenBao audit projection requires separate service and reader identities")
	}
	transport.PeerSPKISHA256 = serverKey
	transport.Path = openBaoAuditProjectionPath
	transport.MinTLSVersion = tls.VersionTLS13
	transport.RequestLimit = dbordereffect.OpenBaoAuditProjectionLimit
	transport.ResponseLimit = dbordereffect.OpenBaoAuditProjectionLimit
	transport.CancelDialWithRequest = true
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, errors.New("could not open the OpenBao audit projection transport")
	}
	transport.Path = openBaoAuditCoveragePath
	coverage, err := ownerhttp.New(transport)
	if err != nil {
		return nil, errors.New("could not open the OpenBao audit coverage transport")
	}
	transport.Path = openBaoCurrentAuditProjectionPath
	transport.RequestLimit = assignmentOpenBaoV2PortLimit
	current, err := ownerhttp.New(transport)
	if err != nil {
		return nil, errors.New("could not open the current OpenBao audit projection transport")
	}
	return &assignmentDatabaseOpenBaoAuditReader{client: client, coverage: coverage, current: current,
		origin: pin.Origin, serverKey: serverKey, clientKey: clientKey}, nil
}

func (r *assignmentDatabaseOpenBaoAuditReader) bind(lifetime context.Context, owner *dborderbridge.NativeOwnerConfig) error {
	registry, bao := owner.Registry, &owner.OpenBao
	observer, issuer, enrollment, broker := &bao.Observer, bao.NativeIssuer, bao.Enrollment, bao.Broker
	if observer.ReadAudit != nil || observer.ReadAuditProjection != nil || !jwsv1.ValidJTI(enrollment.Generation) {
		return dborderowner.ErrInvalid
	}
	root := registry.Vault
	root.Namespace = ""
	policy := dbordereffect.OpenBaoAuditProjectionPolicy{InstallationID: registry.Scope.InstallationID, Vault: root,
		VaultPathPrefix: registry.VaultPathPrefix, DeviceID: issuer.Audit.DeviceID, DeviceEpoch: issuer.Audit.DeviceEpoch,
		ClockUncertainty: observer.AuditClockUncertainty}
	if !registry.EnvironmentScoped || !observer.EnvironmentScoped || !issuer.EnvironmentScoped || !enrollment.EnvironmentScoped ||
		registry.Scope != observer.Scope || registry.Scope != issuer.Scope || registry.Scope != enrollment.Scope ||
		registry.Vault != observer.Audit.Vault || observer.Audit != issuer.Audit || observer.Audit != enrollment.Audit ||
		observer.Audit != broker.AuditClock.Source || r.origin == registry.Vault.Origin ||
		r.serverKey == broker.ServerSPKISHA256 || r.clientKey == broker.ServerSPKISHA256 ||
		registry.VaultPathPrefix != observer.VaultPathPrefix || issuer.Generation != enrollment.Generation ||
		!policy.Valid() || !policy.MatchesSource(registry.Scope, observer.Audit) {
		return dborderowner.ErrDenied
	}
	read := func(ctx context.Context, query dbordereffect.OpenBaoAuditProjectionQuery) (dbordereffect.OpenBaoAuditProjectionFacts, error) {
		if query.Order.Key.Scope != registry.Scope || query.Audit.Source != issuer.Audit || query.Enrollment.Generation != enrollment.Generation {
			return dbordereffect.OpenBaoAuditProjectionFacts{}, dborderowner.ErrDenied
		}
		return dbordereffect.ReadOpenBaoAuditProjection(ctx, policy, query, r.post)
	}
	observer.ReadAuditProjection = bindAssignmentDatabaseRead(lifetime, read)
	if confirm := bao.ConfirmAuditEnrollment; confirm != nil {
		bao.ConfirmAuditEnrollment = bindAssignmentDatabaseRead(lifetime, func(ctx context.Context, readback dbordereffect.OpenBaoBindingEnrollmentReadback) (time.Time, error) {
			if readback.Enrollment.Generation != enrollment.Generation || readback.Lease.Query.Source != issuer.Audit ||
				readback.Lease.Query.Claim.Request.Intent.Order.Key.Scope != registry.Scope {
				return time.Time{}, dborderowner.ErrDenied
			}
			until, err := confirm(ctx, readback)
			if err != nil || !time.Now().Before(until) {
				return time.Time{}, dborderowner.ErrUnavailable
			}
			ctx, cancel := context.WithDeadline(ctx, until)
			defer cancel()
			if err := r.confirmCoverage(ctx, policy); err != nil {
				return time.Time{}, err
			}
			return until, nil
		})
	}
	return nil
}

func (r *assignmentDatabaseOpenBaoAuditReader) post(ctx context.Context, request dbordereffect.OpenBaoAuditProjectionRequest,
) (dbordereffect.OpenBaoAuditProjectionResponse, error) {
	var response dbordereffect.OpenBaoAuditProjectionResponse
	body, err := json.Marshal(request)
	if err != nil {
		return response, dborderowner.ErrInvalid
	}
	raw, err := r.client.Post(ctx, body)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return response, dborderowner.ErrUnavailable
	}
	if !decodeDatabaseOwnerPacket(raw, &response) {
		return dbordereffect.OpenBaoAuditProjectionResponse{}, dborderowner.ErrDenied
	}
	return response, nil
}

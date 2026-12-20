// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type cnpgKindQualificationEndpoint struct {
	Owner         ReadOwner `json:"owner"`
	APIServerUID  string    `json:"apiServerUid"`
	ClientPinsUID string    `json:"clientPinsUid"`
}

func (p cnpgKindQualificationEndpoint) projectionPinReader(cnpg *AssignmentDatabaseCNPG) (func(context.Context) (string, error), error) {
	kube := cnpg.file.Kubernetes
	return newCNPGKindProjectionServerPinReader(dbordereffect.CNPGWriterGuardAPIServer{
		Origin: kube.Origin, UID: p.APIServerUID, SPKISHA256: cnpg.serverPin,
	}, kube.CAFile, kube.TokenFile, p.ClientPinsUID)
}

func (a *cnpgKindWriterFenceAuthority) migrationReadPeer(ctx context.Context, state *tls.ConnectionState) (bool, error) {
	if state == nil || state.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false, dborderowner.ErrDenied
	}
	leaf := state.PeerCertificates[0]
	holder := ownerhttp.MatchesPeerURI(leaf, qualificationCaptureTargetURI)
	if !holder && !ownerhttp.MatchesPeerURI(leaf, cnpgKindCaptureCaller) {
		return false, dborderowner.ErrDenied
	}
	peer, err := a.guardStatePeer(ctx)
	if err != nil {
		return false, err
	}
	if !peer.allows(state, holder, cnpgKindCaptureCaller) {
		return false, dborderowner.ErrDenied
	}
	return holder, nil
}

func (p cnpgKindQualificationEndpoint) migrationPublicationReader(cnpg *AssignmentDatabaseCNPG, reserved ...[sha256.Size]byte) (
	dborderbridge.ReadNativeMigrationDatabaseOrder, error,
) {
	if cnpg == nil || !cnpg.file.Kubernetes.ManagedQualification ||
		p.Owner.Origin != cnpgKindWriterFenceOrigin || p.Owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, dborderowner.ErrInvalid
	}
	getPin, err := p.projectionPinReader(cnpg)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var client *ownerhttp.Client
	var admitted string
	open := func(ctx context.Context) (*ownerhttp.Client, string, error) {
		mu.Lock()
		defer mu.Unlock()
		if client == nil {
			pin, err := getPin(ctx)
			if err != nil {
				return nil, "", err
			}
			digest, err := ownerFingerprint(pin)
			if err != nil || slices.Contains(reserved, digest) {
				return nil, "", dborderowner.ErrDenied
			}
			next, err := newCNPGKindProjectionClient(AssignmentDatabaseQualificationEndpoint{Owner: p.Owner, PeerSPKISHA256: pin},
				cnpgKindCaptureCaller, kindidentity.DatabaseMigrationPublicationReadPath, kindidentity.DatabasePublicationReadLimit,
				kindidentity.DatabasePublicationReadLimit)
			if err != nil {
				return nil, "", err
			}
			admitted, client = pin, next
		}
		return client, admitted, nil
	}
	return func(ctx context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		var empty dborderbridge.NativeMigrationDatabaseObservation
		client, pin, err := open(ctx)
		if err != nil {
			return empty, err
		}
		fact, readErr := kindidentity.ReadDatabaseMigrationPublication(ctx, client, order, subject, version, nil, nil)
		if readErr != nil && !errors.Is(readErr, dborderowner.ErrDenied) {
			return empty, readErr
		}
		current, err := getPin(ctx)
		if err != nil || current != pin || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		return fact, readErr
	}, nil
}

func newCNPGKindHolderMigrationReader(endpoint AssignmentDatabaseQualificationEndpoint, lease dbordereffect.CNPGMigrationLeaseRequest,
	receipt dbordereffect.CNPGMigrationApprovalReceipt,
) (dborderbridge.ReadNativeMigrationDatabaseOrder, error) {
	if !lease.Valid() {
		return nil, dborderowner.ErrDenied
	}
	client, err := newCNPGKindProjectionClient(endpoint, qualificationCaptureTargetURI, kindidentity.DatabaseMigrationPublicationReadPath,
		kindidentity.DatabasePublicationReadLimit, kindidentity.DatabasePublicationReadLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		if subject != receipt.Approval.SubjectID || order != lease.Key.Database.Order || version != lease.Key.Database.RegisteredVersion {
			return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
		}
		return kindidentity.ReadDatabaseMigrationPublication(ctx, client, order, subject, version, &lease, &receipt)
	}, nil
}

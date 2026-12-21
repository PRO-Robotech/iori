// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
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
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type cnpgKindQualificationEndpoint struct {
	Owner              ReadOwner `json:"owner"`
	PeerSPKISHA256File string    `json:"peerSpkiSha256File"`
}

const cnpgKindProjectionPinMount = "/var/run/iori/cnpg-projection-pin"
const cnpgKindProjectionPinFile = cnpgKindProjectionPinMount + "/" + kindQualificationTargetServerPin

func (p cnpgKindQualificationEndpoint) valid() bool {
	return p.Owner.Origin == cnpgKindWriterFenceOrigin && p.Owner.PeerURI == cnpgKindWriterFenceServer &&
		p.PeerSPKISHA256File == cnpgKindProjectionPinFile
}

func (p cnpgKindQualificationEndpoint) projectionPinReader(cnpg *AssignmentDatabaseCNPG) (func(context.Context) (string, error), error) {
	if cnpg == nil || !cnpg.file.Kubernetes.ManagedQualification || !p.valid() {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context) (string, error) {
		if ctx == nil || ctx.Err() != nil {
			return "", dborderowner.ErrUnavailable
		}
		values, err := loadProjectedPublicPinValues(cnpgKindProjectionPinMount, []string{kindQualificationTargetServerPin})
		pin := values[kindQualificationTargetServerPin]
		if _, ok := canonicalPublicPin(pin, false); err != nil || !ok || ctx.Err() != nil {
			return "", dborderowner.ErrUnavailable
		}
		return pin, nil
	}, nil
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
	projection, err := p.migrationProjection(cnpg, cnpgKindCaptureCaller, reserved...)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		var empty dborderbridge.NativeMigrationDatabaseObservation
		client, pin, err := projection.open(ctx, kindidentity.DatabaseMigrationPublicationReadPath, kindidentity.DatabasePublicationReadLimit)
		if err != nil {
			return empty, err
		}
		fact, readErr := kindidentity.ReadDatabaseMigrationPublication(ctx, client, order, subject, version, nil, nil)
		if readErr != nil && !errors.Is(readErr, dborderowner.ErrDenied) {
			return empty, readErr
		}
		if err := projection.confirm(ctx, pin); err != nil {
			return empty, err
		}
		return fact, readErr
	}, nil
}

type cnpgKindMigrationProjection struct {
	owner    ReadOwner
	caller   string
	lookup   func(context.Context) (string, error)
	reserved [][sha256.Size]byte
	mu       sync.Mutex
	pin      string
	clients  map[string]*ownerhttp.Client
}

func (p cnpgKindQualificationEndpoint) migrationProjection(cnpg *AssignmentDatabaseCNPG, caller string, reserved ...[sha256.Size]byte) (
	*cnpgKindMigrationProjection, error,
) {
	getPin, err := p.projectionPinReader(cnpg)
	if err != nil {
		return nil, err
	}
	return &cnpgKindMigrationProjection{owner: p.Owner, caller: caller,
		lookup: getPin, reserved: slices.Clone(reserved), clients: make(map[string]*ownerhttp.Client)}, nil
}

func (p *cnpgKindMigrationProjection) open(ctx context.Context, path string, limit int) (*ownerhttp.Client, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pin, err := p.lookup(ctx)
	if err != nil {
		return nil, "", err
	}
	digest, valid := canonicalPublicPin(pin, false)
	if !valid || slices.Contains(p.reserved, digest) {
		return nil, "", dborderowner.ErrDenied
	}
	if pin != p.pin {
		// Projection clients disable keep-alives. In-flight calls keep their
		// original transports and confirm the pin used for their own request.
		clear(p.clients)
		p.pin = pin
	}
	if existing := p.clients[path]; existing != nil {
		return existing, pin, nil
	}
	endpoint := AssignmentDatabaseQualificationEndpoint{Owner: p.owner, PeerSPKISHA256: pin}
	client, err := newCNPGKindProjectionClient(endpoint, p.caller, path, limit, limit)
	if err != nil {
		return nil, "", err
	}
	p.clients[path] = client
	return client, pin, nil
}

func (p *cnpgKindMigrationProjection) confirm(ctx context.Context, pin string) error {
	current, err := p.lookup(ctx)
	if err != nil || pin == "" || current != pin || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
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

// migrationReadbacks supplies the order and Pod witness readers for an exact
// holder operation. It uses the existing capture identity and public pins.
func (keys cnpgKindPublicKeys) migrationReadbacks(lease dbordereffect.CNPGMigrationLeaseRecord,
	receipt dbordereffect.CNPGMigrationApprovalReceipt, handoff workloadfederation.JobMigrationHandoff,
) (dborderbridge.ReadNativeMigrationDatabaseOrder, dbordereffect.ReadCNPGMigrationJobWitness, error) {
	if !lease.Valid() || handoff.Witness.Run.Key != lease.Request.Job || handoff.Witness.Pod.PodUID != lease.Request.Key.PodUID {
		return nil, nil, dborderowner.ErrDenied
	}
	receipt.Signature = bytes.Clone(receipt.Signature)
	endpoint, err := keys.projectionEndpoint()
	if err != nil {
		return nil, nil, err
	}
	database, err := newCNPGKindHolderMigrationReader(endpoint, lease.Request, receipt)
	if err != nil {
		return nil, nil, err
	}
	job, err := newCNPGKindProjectionClient(endpoint, qualificationCaptureTargetURI, kindidentity.JobMigrationObservationPath,
		kindidentity.JobMigrationObservationLimit, kindidentity.JobMigrationObservationLimit)
	if err != nil {
		return nil, nil, err
	}
	confirm := func(ctx context.Context) error {
		if ctx == nil || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		current, err := keys.projectionEndpoint()
		if err != nil || current != endpoint || ctx.Err() != nil {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return func(ctx context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
			fact, err := database(ctx, subject, order, version)
			if verify := confirm(ctx); verify != nil {
				return dborderbridge.NativeMigrationDatabaseObservation{}, verify
			}
			return fact, err
		}, func(ctx context.Context, key jobledger.Key, pod dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
			if key != lease.Request.Job || pod.Name != handoff.Witness.Pod.PodName || pod.UID != lease.Request.Key.PodUID {
				return dbordereffect.CNPGMigrationJobWitness{}, dborderowner.ErrDenied
			}
			fact, err := kindidentity.ReadMigrationJobObservation(ctx, job, lease, handoff, receipt)
			if verify := confirm(ctx); verify != nil {
				return dbordereffect.CNPGMigrationJobWitness{}, verify
			}
			return fact, err
		}, nil
}

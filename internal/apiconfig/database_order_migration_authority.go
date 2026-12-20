// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentCNPGMigrationDatabaseAuthority struct {
	Peer         assignmentCNPGMigrationDatabasePeer  `json:"peer"`
	ApprovalPeer *assignmentCNPGMigrationDatabasePeer `json:"approvalPeer,omitempty"`
	Kaname       KanameAuthorities                    `json:"kaname"`
	IAM          KanameScopedPeer                     `json:"iam"`
	Model        kanameregistry.ModelPin              `json:"model"`
}

type assignmentCNPGMigrationDatabasePeer struct {
	PeerURI            string `json:"peerUri"`
	PeerSPKISHA256     string `json:"peerSpkiSha256,omitempty"`
	PeerSPKISHA256File string `json:"peerSpkiSha256File,omitempty"`
}

type scopedMigrationDatabaseReads struct {
	order   dborderbridge.ReadNativeMigrationDatabaseOrder
	preview dborderbridge.ReadNativeMigrationDatabase
}

func (p assignmentCNPGMigrationDatabaseAuthority) peers() ([]AssignmentDatabaseQualificationPeer, error) {
	configured := []assignmentCNPGMigrationDatabasePeer{p.Peer}
	if p.ApprovalPeer != nil {
		configured = append(configured, *p.ApprovalPeer)
	}
	var peers []AssignmentDatabaseQualificationPeer
	for _, profile := range configured {
		pin, err := assignmentDatabaseOpenBaoV2Pin(profile.PeerSPKISHA256, profile.PeerSPKISHA256File)
		if err != nil || pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(profile.PeerURI) {
			return nil, dborderowner.ErrInvalid
		}
		if len(peers) > 0 && (pin == peers[0].SPKISHA256 || profile.PeerURI == peers[0].URI) {
			return nil, dborderowner.ErrDenied
		}
		peers = append(peers, AssignmentDatabaseQualificationPeer{URI: profile.PeerURI, SPKISHA256: pin})
	}
	return peers, nil
}

func (p assignmentCNPGMigrationDatabaseAuthority) open(owner *dborderbridge.NativeOwner, cfg dborderbridge.NativeOwnerConfig,
	probe dborderbridge.NativeDatabaseProviderProbeConfig, vaultAudience string,
) (scopedMigrationDatabaseReads, func(), error) {
	var empty scopedMigrationDatabaseReads
	iam, iamLeaf, uri, err := p.IAM.load()
	if err != nil {
		return empty, nil, err
	}
	callers, err := p.peers()
	if err != nil {
		return empty, nil, err
	}
	descriptor, registration, err := p.Kaname.loadRegistration(iam.TLS)
	if err != nil {
		return empty, nil, err
	}
	regLeaf := registration.TLS.Certificates[0].Leaf
	for _, caller := range callers {
		if uri == caller.URI || sha256.Sum256(iamLeaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 ||
			regLeaf.URIs[0].String() == caller.URI || sha256.Sum256(regLeaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
			return empty, nil, dborderowner.ErrDenied
		}
	}
	reg, err := kanameauthority.OpenRegistration(descriptor, registration)
	if err != nil {
		return empty, nil, err
	}
	checkRegistration, err := kanameregistry.NewDatabaseRegistration(reg, p.Model, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		return empty, nil, errors.Join(err, reg.Close())
	}
	check, err := kanameauthority.OpenEffectReader(iam)
	if err != nil {
		return empty, nil, errors.Join(err, reg.Close())
	}
	order, err := owner.MigrationDatabaseOrderReader(cfg, probe, vaultAudience, checkRegistration, check.CheckDatabaseMigrationSubject)
	if err != nil {
		return empty, nil, errors.Join(err, check.Close(), reg.Close())
	}
	readers := scopedMigrationDatabaseReads{order: order}
	if p.ApprovalPeer != nil {
		readers.preview, err = owner.MigrationDatabaseReader(cfg, probe, vaultAudience, checkRegistration, check.CheckDatabaseMigrationSubject)
		if err != nil {
			return empty, nil, errors.Join(err, check.Close(), reg.Close())
		}
	}
	return readers, func() {
		_ = check.Close()
		_ = reg.Close()
	}, nil
}

func (s *activeDatabaseWriterSessions) migrationDatabase(ctx context.Context, subject string, order dborderowner.EffectOrder, version string,
) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	entry, err := s.lookup(ctx, order.Key.Scope)
	if err != nil {
		return dborderbridge.NativeMigrationDatabaseObservation{}, err
	}
	if entry.migration.order == nil {
		return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
	}
	return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		return entry.migration.order(read, subject, order, version)
	})
}

func (s *activeDatabaseWriterSessions) migrationDatabasePreview(ctx context.Context, subject string, basis dborderstatus.Basis, version string,
) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	scope := dborderowner.Scope{InstallationID: basis.InstallationID, Address: basis.Address}
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return dborderbridge.NativeMigrationDatabaseObservation{}, err
	}
	if entry.migration.preview == nil {
		return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
	}
	return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		return entry.migration.preview(read, subject, basis, version)
	})
}

// The Job runtime opens before the directory. Resolve its in-process reader
// at each use, once the installation is serving and the scoped writer exists.
func (w *loadedAssignmentInstallationWorkload) readAssignmentMigrationDatabase(ctx context.Context, subject string,
	order dborderowner.EffectOrder, version string,
) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	if w == nil {
		return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrUnavailable
	}
	return w.databaseWriterSessions.migrationDatabase(ctx, subject, order, version)
}

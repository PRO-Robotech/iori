//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"net/http"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The proxy reuses the scoped, read-only API target authority and its WAL
// client. The dry-run token and capture seed belong to the separate collector.
type databaseQualificationIssuerEnrollment struct {
	AuditEpochUID    string                                     `json:"auditEpochUid"`
	CNPGFile         string                                     `json:"cnpgFile"`
	ControllerID     string                                     `json:"controllerId"`
	HomeAccountID    string                                     `json:"homeAccountId"`
	Read             AssignmentDatabaseQualificationReadProfile `json:"read"`
	ApprovalSeedFile string                                     `json:"approvalSeedFile"`
	CentralCapture   *cnpgKindQualificationEndpoint             `json:"centralCapture"`
}

func (p databaseQualificationIssuerEnrollment) mount(server *http.Server, o *nativeWorkloadObservation,
	component string, peers []referencemeta.DatabaseOwnerPeer, readTarget databaseMetadataTargetRead, wal store.WALAuthority,
) (readInstalledCNPGProfile, error) {
	var caller AssignmentDatabaseQualificationPeer
	for _, peer := range peers {
		if peer.Role == referencemeta.DatabaseProvisionerRole && peer.URI == installationControllerProxyURI {
			if caller.URI != "" {
				return nil, dborderowner.ErrDenied
			}
			caller = AssignmentDatabaseQualificationPeer{URI: peer.URI, SPKISHA256: peer.SPKISHA256}
		}
	}
	if caller.URI == "" || o == nil || readTarget == nil {
		return nil, dborderowner.ErrInvalid
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return nil, err
	}
	registry := dborderbridge.InstallationRegistry{
		InstallationID: o.installation, ControllerID: p.ControllerID, HomeAccountID: p.HomeAccountID,
		ClusterID: o.cluster, VaultAudience: o.profile.VaultAudience,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: o.config.TargetID, ComponentID: component,
			RequiredPlatforms: []string{"linux/amd64"}},
	}
	read, err := p.Read.load(cnpg, registry, wal)
	if err != nil {
		return nil, err
	}
	read.ReadTarget = readTarget
	if p.CentralCapture == nil || !p.CentralCapture.valid() || !jwsv1.ValidJTI(p.AuditEpochUID) || read.Migration != nil {
		return nil, dborderowner.ErrDenied
	}
	transport, peer, err := loadControllerEndpoint(p.CentralCapture.Owner, read.Timeout)
	if err != nil {
		return nil, err
	}
	leaf := transport.ClientCertificate.Leaf
	if leaf == nil || peer.ClientURI != cnpgKindCaptureCaller || !ownerhttp.MatchesPeerURI(leaf, cnpgKindCaptureCaller) ||
		ownerhttp.MatchesPeerURI(leaf, caller.URI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	capture, err := p.CentralCapture.client(o.installation, cnpg, &read, caller, p.AuditEpochUID)
	if err != nil {
		return nil, err
	}
	handler, err := OpenAssignmentDatabaseQualificationIssuer(AssignmentDatabaseQualificationIssuerConfig{
		Read: read, Caller: caller, ApprovalSeedFile: p.ApprovalSeedFile, Capture: capture,
	})
	if err != nil {
		return nil, err
	}
	if err := mountQualificationAuthority(server, AssignmentDatabaseQualificationIssuePath, caller, handler); err != nil {
		return nil, err
	}
	return read.published.profile, nil
}

func (p cnpgKindQualificationEndpoint) client(installation string, cnpg *AssignmentDatabaseCNPG,
	read *AssignmentDatabaseQualificationReadConfig, caller AssignmentDatabaseQualificationPeer, epochUID string,
) (*AssignmentDatabaseQualificationCaptureClient, error) {
	if read == nil || cnpg == nil || !jwsv1.ValidJTI(epochUID) || read.CNPG != cnpg || read.published != nil || installation != "iori-mvp" || !cnpg.file.Kubernetes.ManagedQualification ||
		p.Owner.Origin != cnpgKindWriterFenceOrigin || p.Owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, dborderowner.ErrInvalid
	}
	getPin, err := p.projectionPinReader(cnpg)
	if err != nil {
		return nil, err
	}
	capturePin, err := qualificationKeyPin(read.CapturePublicKey)
	if err != nil {
		return nil, err
	}
	client := deferredCNPGKindQualificationClient(p.Owner, cnpgKindCaptureCaller, getPin, caller.SPKISHA256, capturePin)
	order, err := newCNPGKindOrderObservations(client, read.CapturePublicKey)
	if err != nil {
		return nil, err
	}
	read.published = &cnpgIssuerObservations{profile: publishedCNPGProfile(client, epochUID), order: order}
	return &AssignmentDatabaseQualificationCaptureClient{
		installation: installation, key: slices.Clone(read.CapturePublicKey),
		serverPeer: AssignmentDatabaseQualificationPeer{URI: p.Owner.PeerURI},
		readInstalled: func(ctx context.Context, request dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
			return readCNPGKindQualificationCapture(ctx, client, request)
		},
	}, nil
}

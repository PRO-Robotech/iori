//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The proxy reuses the scoped, read-only API target authority and its WAL
// client. The dry-run token and capture seed belong to the separate collector.
type databaseQualificationIssuerEnrollment struct {
	CNPGFile         string                                     `json:"cnpgFile"`
	ControllerID     string                                     `json:"controllerId"`
	HomeAccountID    string                                     `json:"homeAccountId"`
	Read             AssignmentDatabaseQualificationReadProfile `json:"read"`
	ApprovalSeedFile string                                     `json:"approvalSeedFile"`
	Capture          AssignmentDatabaseQualificationEndpoint    `json:"capture"`
}

func (p databaseQualificationIssuerEnrollment) mount(server *http.Server, o *nativeWorkloadObservation,
	component string, peers []referencemeta.DatabaseOwnerPeer, readTarget databaseMetadataTargetRead, wal store.WALAuthority,
) error {
	var caller AssignmentDatabaseQualificationPeer
	for _, peer := range peers {
		if peer.Role == referencemeta.DatabaseProvisionerRole && peer.URI == installationControllerProxyURI {
			if caller.URI != "" {
				return dborderowner.ErrDenied
			}
			caller = AssignmentDatabaseQualificationPeer{URI: peer.URI, SPKISHA256: peer.SPKISHA256}
		}
	}
	if caller.URI == "" || o == nil || readTarget == nil {
		return dborderowner.ErrInvalid
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return err
	}
	registry := dborderbridge.InstallationRegistry{
		InstallationID: o.installation, ControllerID: p.ControllerID, HomeAccountID: p.HomeAccountID,
		ClusterID: o.cluster, VaultAudience: o.profile.VaultAudience,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: o.config.TargetID, ComponentID: component,
			RequiredPlatforms: []string{"linux/amd64"}},
	}
	read, err := p.Read.load(cnpg, registry, wal)
	if err != nil {
		return err
	}
	read.ReadTarget = readTarget
	transport, err := p.Capture.load(read.Timeout)
	if err != nil {
		return err
	}
	leaf := transport.ClientCertificate.Leaf
	if leaf == nil || ownerhttp.MatchesPeerURI(leaf, caller.URI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
		return dborderowner.ErrDenied
	}
	if cnpg.file.Kubernetes.ServerCA != nil {
		cnpg.serverCertificate, err = newAssignmentCNPGServerMetadataClient(transport)
		if err != nil {
			return err
		}
	}
	capture, err := NewAssignmentDatabaseQualificationCaptureClient(o.installation, read.CapturePublicKey, transport)
	if err != nil {
		return err
	}
	handler, err := OpenAssignmentDatabaseQualificationIssuer(AssignmentDatabaseQualificationIssuerConfig{
		Read: read, Caller: caller, ApprovalSeedFile: p.ApprovalSeedFile, Capture: capture,
	})
	if err != nil {
		return err
	}
	return mountQualificationAuthority(server, AssignmentDatabaseQualificationIssuePath, caller, handler)
}

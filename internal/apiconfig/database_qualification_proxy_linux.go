//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"sync"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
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
	CentralCapture   *cnpgKindQualificationEndpoint             `json:"centralCapture,omitempty"`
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
		err = cnpg.bindRemoteCertificateMetadata(transport)
		if err != nil {
			return err
		}
	}
	var capture *AssignmentDatabaseQualificationCaptureClient
	if p.CentralCapture != nil {
		if p.CentralCapture.Owner.TLS != p.Capture.Owner.TLS {
			return dborderowner.ErrDenied
		}
		capture, err = p.CentralCapture.client(o.installation, cnpg, read, caller)
	} else {
		if o.installation == "iori-mvp" && cnpg.file.Kubernetes.ManagedQualification {
			return dborderowner.ErrDenied
		}
		capture, err = NewAssignmentDatabaseQualificationCaptureClient(o.installation, read.CapturePublicKey, transport)
	}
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

type cnpgKindQualificationEndpoint struct {
	Owner         ReadOwner `json:"owner"`
	APIServerUID  string    `json:"apiServerUid"`
	ClientPinsUID string    `json:"clientPinsUid"`
}

func (p cnpgKindQualificationEndpoint) client(installation string, cnpg *AssignmentDatabaseCNPG,
	read AssignmentDatabaseQualificationReadConfig, caller AssignmentDatabaseQualificationPeer,
) (*AssignmentDatabaseQualificationCaptureClient, error) {
	if installation != "iori-mvp" || !cnpg.file.Kubernetes.ManagedQualification ||
		p.Owner.Origin != cnpgKindWriterFenceOrigin || p.Owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, dborderowner.ErrInvalid
	}
	kube := cnpg.file.Kubernetes
	getPin, err := newCNPGKindProjectionServerPinReader(dbordereffect.CNPGWriterGuardAPIServer{
		Origin: kube.Origin, UID: p.APIServerUID, SPKISHA256: cnpg.serverPin,
	}, kube.CAFile, kube.TokenFile, p.ClientPinsUID)
	if err != nil {
		return nil, err
	}
	capturePin, err := qualificationKeyPin(read.CapturePublicKey)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var client cnpgKindQualificationCall
	var admitted string
	open := func(ctx context.Context) (cnpgKindQualificationCall, string, error) {
		mu.Lock()
		defer mu.Unlock()
		if client == nil {
			pin, err := getPin(ctx)
			if err != nil {
				return nil, "", err
			}
			pinValue, err := ownerFingerprint(pin)
			if err != nil || pinValue == caller.SPKISHA256 || pinValue == capturePin {
				return nil, "", dborderowner.ErrDenied
			}
			current, err := newCNPGKindQualificationClient(AssignmentDatabaseQualificationEndpoint{
				Owner: p.Owner, PeerSPKISHA256: pin,
			}, cnpgKindCaptureCaller)
			if err != nil {
				return nil, "", err
			}
			admitted, client = pin, current
		}
		return client, admitted, nil
	}
	return &AssignmentDatabaseQualificationCaptureClient{
		installation: installation, key: slices.Clone(read.CapturePublicKey),
		serverPeer: AssignmentDatabaseQualificationPeer{URI: p.Owner.PeerURI},
		readInstalled: func(ctx context.Context, request dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
			var empty dbordereffect.SignedCNPGQualificationCapture
			client, pin, err := open(ctx)
			if err != nil {
				return empty, err
			}
			result, err := readCNPGKindQualificationCapture(ctx, client, request)
			if err != nil {
				return empty, err
			}
			current, err := getPin(ctx)
			if err != nil || current != pin || ctx.Err() != nil {
				return empty, dborderowner.ErrDenied
			}
			return result, nil
		},
	}, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/dbmigrationapi"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
)

const (
	installedDatabaseMigrationTarget   = "native-jobs"
	installedDatabaseMigrationAudience = "https://openbao.prt-openbao.svc.cluster.local:8200/workload"
	installedMigrationApprovalMount    = "/var/run/iori/database-migration-approval"
	installedMigrationApprovalSeed     = installedMigrationApprovalMount + "/migration-approval.seed"
	installedMigrationApprovalKey      = installedMigrationApprovalMount + "/iori-api-migration-approval.ed25519"
	installedMigrationApprovalSPKI     = installedMigrationApprovalMount + "/iori-proxy-server.spki.sha256"
)

type databaseMigrationConfig struct {
	SigningSeedFile      string `json:"signingSeedFile"`
	ApprovalPeerSPKIFile string `json:"approvalPeerSpkiSha256File"`
}

func (p databaseMigrationConfig) load(c Config) (*dbmigrationapi.Config, error) {
	profile, err := c.databaseMigrationProfile()
	if err != nil {
		return nil, err
	}
	if p.SigningSeedFile != installedMigrationApprovalSeed || p.ApprovalPeerSPKIFile != installedMigrationApprovalSPKI {
		return nil, errors.New("database migration requires the installed API signing and proxy pin files")
	}
	status := c.Runtime.DatabaseOrderStatus
	database := c.Platform.References.Databases
	if status == nil || status.Origin != installedDatabaseProviderOrigin || status.PeerURI != installedDatabaseProviderURI ||
		status.Timeout.Value() != 2*time.Second || database.EmptyCatalog || database.Owner == nil ||
		database.Owner.Origin != installedDatabaseMetadataOrigin || database.Owner.PeerURI != installedDatabaseMetadataURI ||
		status.CAFile != database.Owner.TLS.CAFile {
		return nil, errors.New("database migration requires the installed database status and metadata transports")
	}
	providerPin, err := databaseDirectoryPeerFingerprint(status.PeerURI, status.PeerSPKISHA256)
	if err != nil {
		return nil, err
	}
	proxyPin, err := databaseProjectedPin(p.ApprovalPeerSPKIFile)
	if err != nil {
		return nil, err
	}
	clientPin, err := databaseProjectedPin(filepath.Join(installedPublicPinsMount, publicPinAPICaller))
	if err != nil {
		return nil, err
	}
	if providerPin == proxyPin || providerPin == clientPin || proxyPin == clientPin {
		return nil, errors.New("database migration requires separate client, database provider and proxy SPKI pins")
	}
	transport, err := database.Owner.TLS.Load()
	if err != nil {
		return nil, err
	}
	leaf := transport.Certificates[0].Leaf
	if !ownerhttp.MatchesPeerURI(leaf, installedDatabaseStatusCaller) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != clientPin {
		return nil, errors.New("database migration requires the exact installed API client certificate")
	}
	pair := database.Owner.TLS
	owner := ownerhttp.Config{ClientCertificate: transport.Certificates[0], ReadClientCertificate: func(context.Context) (tls.Certificate, error) {
		return loadAdmissionKeyPair(pair.CertificateFile, pair.KeyFile)
	}, RootCAs: transport.RootCAs, Timeout: dborderowner.DatabaseProviderProbeLifetime, CancelDialWithRequest: true}
	preview := owner
	preview.Origin, preview.PeerURI, preview.PeerSPKISHA256 = status.Origin, status.PeerURI, providerPin
	writer := owner
	writer.Origin, writer.PeerURI, writer.PeerSPKISHA256 = installationProxyPolicyOrigin, installedDatabaseMetadataURI, proxyPin
	writer.Timeout = 3 * time.Second

	profile.SigningKey, err = loadDatabaseMigrationSigningKey(p.SigningSeedFile, installedMigrationApprovalKey)
	if err != nil {
		return nil, err
	}
	config, err := openDatabaseMigrationClients(profile, preview, writer)
	if err != nil {
		clear(profile.SigningKey)
		return nil, err
	}
	return config, nil
}

func (c Config) databaseMigrationProfile() (dbmigrationapi.Config, error) {
	var empty dbmigrationapi.Config
	placement := c.Platform.Placement.InitialWorkload
	projection := c.VaultProjectionAuthority
	workload := c.Runtime.WorkloadEnrollment
	if c.InstallationID != "iori-mvp" || c.Runtime.EmptyControllerCatalog || c.Runtime.KanameAuthorities == nil ||
		placement == nil || projection == nil || projection.NativeWorkloads == nil || workload == nil ||
		c.Platform.Evidence.InitialWorkloadReadback == nil || c.Platform.Evidence.NativeJobOutcome == nil ||
		workload.ClusterID != kindDeliveryCluster || workload.VaultAudience != installedDatabaseMigrationAudience {
		return empty, errors.New("database migration requires the installed native Job and workload authorities")
	}
	native := projection.NativeWorkloads
	if placement.JobTargetID != installedDatabaseMigrationTarget || native.JobTargetID != placement.JobTargetID ||
		placement.WorkloadTargetID != "initial-workload" || native.TargetID != placement.WorkloadTargetID ||
		!ids.IsValid(placement.AccountID, "acc") || native.ControllerHomeAccountID != placement.AccountID ||
		!ids.IsValid(placement.ControllerID, "sva") || native.ControllerSubjectID != placement.ControllerID {
		return empty, errors.New("database migration Job placement differs from the installed controller identity")
	}
	return dbmigrationapi.Config{InstallationID: c.InstallationID, ClusterID: workload.ClusterID, Audience: workload.VaultAudience,
		OwnerID: installedDatabaseMigrationTarget, Installation: service.VaultWorkloadInstallation{
			ControllerHomeAccountID: placement.AccountID, ControllerSubjectID: placement.ControllerID, TargetID: installedDatabaseMigrationTarget,
		}}, nil
}

func loadDatabaseMigrationSigningKey(seedFile, publicFile string) (ed25519.PrivateKey, error) {
	key, err := loadEd25519SigningKey(seedFile, true)
	if err != nil {
		return nil, err
	}
	public, err := loadD5LeasePublicKey(publicFile)
	if err != nil || !public.Equal(key.Public()) || [ed25519.SeedSize]byte(key[:ed25519.SeedSize]) == ([ed25519.SeedSize]byte{}) {
		clear(key)
		return nil, errors.New("database migration approval signer differs from its published key")
	}
	return key, nil
}

func openDatabaseMigrationClients(config dbmigrationapi.Config, preview, approval ownerhttp.Config) (*dbmigrationapi.Config, error) {
	read, err := NewAssignmentCNPGMigrationPreviewClient(config.InstallationID, preview)
	if err != nil {
		return nil, err
	}
	writer, err := jobplatform.NewJobMigrationApprovalWriter(approval)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	config.ReadDatabase = func(ctx context.Context, subject string, basis dborderstatus.Basis, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		if ctx == nil || ctx.Err() != nil || lifetime.Err() != nil {
			return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrUnavailable
		}
		bounded, done := context.WithCancel(ctx)
		defer done()
		stop := context.AfterFunc(lifetime, done)
		defer stop()
		result, err := read(bounded, subject, basis, version)
		if lifetime.Err() != nil {
			return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrUnavailable
		}
		return result, err
	}
	config.PutApproval = writer.ConfirmJobMigrationApproval
	config.StateReader = func(job func(context.Context, jobledger.Key) (dbordereffect.CNPGMigrationJob, error),
		database dborderbridge.ReadNativeMigrationDatabaseOrder,
	) (dbordereffect.ReadCNPGMigrationState, error) {
		return NewAssignmentCNPGMigrationStateReader(job, database)
	}
	return dbmigrationapi.NewConfig(config, func() {
		cancel()
		writer.Close()
	}), nil
}

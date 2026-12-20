// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type NativeCNPGJobMigrationConfig struct {
	BrokerHolder          *nativeCNPGMigrationHolderConfig `json:"brokerHolder,omitempty"`
	CNPGFile              string                           `json:"cnpgFile"`
	ApprovalKeyFile       string                           `json:"approvalKeyFile"`
	Lease                 NativeJobIssuanceConfig          `json:"lease"`
	LeaseWALPeerSPKIFile  string                           `json:"leaseWALPeerSpkiFile"`
	Stage                 NativeCNPGMigrationEndpoint      `json:"stage"`
	Capture               NativeCNPGMigrationEndpoint      `json:"capture"`
	DatabaseProof         NativeCNPGMigrationEndpoint      `json:"databaseProof"`
	CentralDatabaseProof  *cnpgKindQualificationEndpoint   `json:"centralDatabaseProof,omitempty"`
	OpenBaoCAFile         string                           `json:"openBaoCaFile"`
	OpenBaoServerSPKIFile string                           `json:"openBaoServerSpkiFile,omitempty"`
	OpenBaoServerSPKI     string                           `json:"openBaoServerSpkiSha256,omitempty"`
}

type NativeCNPGMigrationEndpoint struct {
	Owner              ReadOwner `json:"owner"`
	PeerSPKISHA256     string    `json:"peerSpkiSha256,omitempty"`
	PeerSPKISHA256File string    `json:"peerSpkiSha256File,omitempty"`
}

func (p NativeCNPGMigrationEndpoint) load(timeout time.Duration) (ownerhttp.Config, error) {
	pin, err := assignmentDatabaseOpenBaoV2Pin(p.PeerSPKISHA256, p.PeerSPKISHA256File)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	transport, _, err := loadControllerEndpoint(p.Owner, timeout)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	transport.PeerSPKISHA256 = pin
	return transport, nil
}

// Validate the selected authority before opening the lease writer or reading the
// local credentials. The broker receives the order and observations from Iori.
func (cfg NativeCNPGJobMigrationConfig) validMigrationReaders() bool {
	central := cfg.CentralDatabaseProof
	if cfg.BrokerHolder != nil && (central == nil || cfg.Capture != (NativeCNPGMigrationEndpoint{}) ||
		!jwsv1.ValidJTI(cfg.BrokerHolder.RecipientUID) || !validMaterialPath(cfg.BrokerHolder.PublicCAFile)) {
		return false
	}
	if central == nil {
		return cfg.DatabaseProof.Owner.Origin == nativeMigrationDatabaseOrigin && cfg.DatabaseProof.Owner.PeerURI == nativeMigrationDatabaseURI
	}
	return cfg.DatabaseProof == (NativeCNPGMigrationEndpoint{}) &&
		central.Owner.Origin == cnpgKindWriterFenceOrigin && central.Owner.PeerURI == cnpgKindWriterFenceServer &&
		jwsv1.ValidJTI(central.APIServerUID) && jwsv1.ValidJTI(central.ClientPinsUID) &&
		central.APIServerUID != central.ClientPinsUID && central.Owner.TLS == cfg.Stage.Owner.TLS &&
		(cfg.BrokerHolder != nil || cfg.Capture.Owner.TLS == central.Owner.TLS)
}

// OpenNativeCNPGJobMigrationDelivery attaches the installed migration ports to
// the existing delivery process and keeps retiring leases after a Pod exits.
// The resolved native Job observer supplies the live Job evidence.
func OpenNativeCNPGJobMigrationDelivery(ctx context.Context, cfg NativeCNPGJobMigrationConfig,
	waitNetwork WaitCNPGMigrationNetwork,
) (*AssignmentCNPGJobMigrationDelivery, func(), error) {
	files := []string{cfg.CNPGFile, cfg.ApprovalKeyFile, cfg.Lease.Database.DSNFile, cfg.LeaseWALPeerSPKIFile, cfg.OpenBaoCAFile}
	if cfg.OpenBaoServerSPKIFile != "" {
		files = append(files, cfg.OpenBaoServerSPKIFile)
	}
	if cfg.BrokerHolder != nil {
		files = append(files, cfg.BrokerHolder.PublicCAFile)
	}
	if ctx == nil || ctx.Err() != nil || waitNetwork == nil || !cfg.validMigrationReaders() || !distinctAssignmentDatabaseFiles(nil, files...) ||
		cfg.Stage.Owner.Origin != "https://"+cnpgMigrationStageHost+cnpgMigrationStageAddress ||
		cfg.Stage.Owner.PeerURI != cnpgMigrationStageServerURI {
		return nil, nil, dborderowner.ErrInvalid
	}
	if cfg.BrokerHolder == nil {
		if cfg.Capture.Owner.Origin != cnpgKindReaderOrigin || cfg.Capture.Owner.PeerURI != "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture" {
			return nil, nil, dborderowner.ErrInvalid
		}
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(cfg.CNPGFile)
	if err != nil {
		return nil, nil, err
	}
	if cnpg.file.Migration == nil || !cnpg.file.Kubernetes.ManagedQualification {
		return nil, nil, dborderowner.ErrDenied
	}
	approvalKey, err := loadD5LeasePublicKey(cfg.ApprovalKeyFile)
	if err != nil || cnpg.approvalKey.Equal(approvalKey) {
		return nil, nil, dborderowner.ErrDenied
	}
	stagePeer, err := cfg.Stage.load(cnpgMigrationStageRequestTimeout)
	if err != nil {
		return nil, nil, err
	}
	var capturePeer ownerhttp.Config
	peers := []ownerhttp.Config{stagePeer}
	if cfg.BrokerHolder == nil {
		capturePeer, err = cfg.Capture.load(cnpgMigrationStageRequestTimeout)
		if err != nil {
			return nil, nil, err
		}
		peers = append(peers, capturePeer)
	}
	baoPin, err := assignmentDatabaseOpenBaoV2Pin(cfg.OpenBaoServerSPKI, cfg.OpenBaoServerSPKIFile)
	if err != nil || !distinctCNPGMigrationTransportKeys(baoPin, peers...) {
		return nil, nil, dborderowner.ErrDenied
	}
	roots, err := LoadRoots(cfg.OpenBaoCAFile)
	if err != nil {
		return nil, nil, err
	}

	var readTLS dbordereffect.ReadCNPGMigrationMachineTLS
	if cfg.BrokerHolder == nil {
		readTLS, err = newCNPGMigrationMachineTLSClient(capturePeer)
		if err != nil {
			return nil, nil, err
		}
	}
	readLease, err := NewAssignmentCNPGMigrationStageLeaseReader(stagePeer)
	if err != nil {
		return nil, nil, err
	}
	issue, err := NewAssignmentCNPGMigrationStageClient(stagePeer)
	if err != nil {
		return nil, nil, err
	}
	readDatabase, err := cfg.migrationDatabaseReader(cnpg, baoPin, stagePeer, capturePeer)
	if err != nil {
		return nil, nil, err
	}
	var jobObservations *cnpgKindMigrationProjection
	if cfg.CentralDatabaseProof != nil {
		pins := [][sha256.Size]byte{baoPin, stagePeer.PeerSPKISHA256}
		if cfg.BrokerHolder == nil {
			pins = append(pins, capturePeer.PeerSPKISHA256)
		}
		jobObservations, err = cfg.CentralDatabaseProof.migrationProjection(cnpg, cnpgKindCaptureCaller, pins...)
		if err != nil {
			return nil, nil, err
		}
	}
	var holder *assignmentCNPGMigrationHolder
	var recipientUID string
	if profile := cfg.BrokerHolder; profile != nil {
		serverCA := cnpg.file.Kubernetes.ServerCA
		if jobObservations == nil || !validMaterialPath(profile.PublicCAFile) || !jwsv1.ValidJTI(profile.RecipientUID) ||
			profile.RecipientUID != cnpg.qualificationActor().UID || serverCA == nil || profile.CADERSHA256 != serverCA.RootDERSHA256 {
			return nil, nil, dborderowner.ErrDenied
		}
		ca, err := readMaterial(profile.PublicCAFile, maxCertificateSize, false)
		if err != nil {
			return nil, nil, err
		}
		holder = &assignmentCNPGMigrationHolder{projection: jobObservations, ca: ca, pin: profile.CADERSHA256, uid: profile.RecipientUID}
		recipientUID = profile.RecipientUID
	}
	stage, err := dbordereffect.NewCNPGMigrationOpenBaoStage(dbordereffect.CNPGMigrationOpenBaoStageConfig{
		Vault: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: kindidentity.CNPGMigrationStageVaultNamespace,
			KVMount: dbordereffect.CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		RootCAs: roots, ServerSPKISHA256: baoPin, Timeout: cnpgMigrationStageOperationTimeout, Issue: issue, RecipientUID: recipientUID,
	})
	if err != nil {
		return nil, nil, err
	}
	database, wal, err := cfg.loadLease()
	if err != nil {
		stage.Close()
		return nil, nil, err
	}
	startup, cancelStartup := context.WithTimeout(ctx, cfg.Lease.Timeout.Value())
	defer cancelStartup()
	journal, err := dbordereffect.OpenCNPGMigrationLeasePostgres(startup, database, wal)
	if err != nil {
		stage.Close()
		return nil, nil, err
	}
	prepare, err := OpenNativeJobIssuanceReader(startup, NativeJobIssuanceConfig{
		Database: Database{DSNFile: "/var/run/iori/job-issuance-reader/issuance-reader.dsn",
			CAFile: "/var/run/iori/job-issuance-reader/postgres-ca.crt"},
		WAL: cfg.Lease.WAL, Timeout: cfg.Lease.Timeout,
	})
	if err != nil {
		journal.Close()
		stage.Close()
		return nil, nil, err
	}
	release := func() {
		prepare.Close()
		journal.Close()
		stage.Close()
	}
	delivery, err := NewAssignmentCNPGJobMigrationDelivery(AssignmentCNPGJobMigrationDeliveryConfig{
		ApprovalKey: approvalKey, ReadDatabase: readDatabase, ReadMachineTLS: readTLS, Journal: journal,
		ReadLease: readLease, ReadPrepare: prepare.ConfirmReceipt, Stage: stage, WaitNetwork: waitNetwork, holder: holder,
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	delivery.jobObservations = jobObservations
	var revocation *dbordereffect.CNPGMigrationRevoker
	if holder == nil {
		revocation, err = dbordereffect.NewCNPGMigrationRevoker(readTLS, journal, stage)
	} else {
		revocation, err = dbordereffect.NewCNPGMigrationHolderRevoker(holder.drain, journal, stage)
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	running, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runCNPGMigrationRevocations(running, revocation.Reconcile)
	}()
	return delivery, sync.OnceFunc(func() {
		stop()
		<-done
		release()
	}), nil
}

func (cfg NativeCNPGJobMigrationConfig) migrationDatabaseReader(cnpg *AssignmentDatabaseCNPG, baoPin [sha256.Size]byte, stage, capture ownerhttp.Config) (
	dborderbridge.ReadNativeMigrationDatabaseOrder, error,
) {
	if cfg.CentralDatabaseProof != nil {
		pins := [][sha256.Size]byte{baoPin, stage.PeerSPKISHA256}
		verifier := cfg.Stage.Owner.TLS
		if cfg.BrokerHolder == nil {
			pins = append(pins, capture.PeerSPKISHA256)
			verifier = cfg.Capture.Owner.TLS
		}
		if cfg.DatabaseProof != (NativeCNPGMigrationEndpoint{}) || cfg.CentralDatabaseProof.Owner.TLS != verifier {
			return nil, dborderowner.ErrDenied
		}
		return cfg.CentralDatabaseProof.migrationPublicationReader(cnpg, pins...)
	}
	if cfg.DatabaseProof.Owner.Origin != nativeMigrationDatabaseOrigin || cfg.DatabaseProof.Owner.PeerURI != nativeMigrationDatabaseURI {
		return nil, dborderowner.ErrInvalid
	}
	database, err := cfg.DatabaseProof.load(dborderowner.DatabaseProviderProbeLifetime)
	if err != nil || !distinctCNPGMigrationTransportKeys(baoPin, stage, capture, database) {
		return nil, dborderowner.ErrDenied
	}
	return NewAssignmentCNPGMigrationDatabaseProofClient("iori-mvp", database)
}

func (cfg NativeCNPGJobMigrationConfig) loadLease() (*pgxpool.Config, *walauthority.Client, error) {
	lease, wal := cfg.Lease, cfg.Lease.WAL
	if lease.Timeout.Value() <= 0 || lease.Timeout.Value() > 15*time.Second ||
		!installedProxyEndpoint(wal.Owner.Origin, wal.Owner.PeerURI, installationProxyWALOrigin) ||
		wal.Profile != walauthority.ProfileKindSingleNode {
		return nil, nil, dborderowner.ErrInvalid
	}
	cfgDB, err := lease.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	conn := cfgDB.ConnConfig
	if conn.User != "iori_job_migration" || conn.Database != "iori" || conn.Host != cnpgMigrationStageDatabaseHost ||
		conn.Port != 5432 || conn.Password != "" || len(conn.Fallbacks) != 0 || conn.TLSConfig == nil ||
		len(conn.TLSConfig.Certificates) != 1 || conn.TLSConfig.Certificates[0].PrivateKey == nil {
		return nil, nil, dborderowner.ErrDenied
	}
	conn.RequireAuth = "none"
	pin, err := databaseProjectedPin(cfg.LeaseWALPeerSPKIFile)
	if err != nil {
		return nil, nil, err
	}
	trust, err := wal.Owner.TLS.Load()
	if err != nil {
		return nil, nil, err
	}
	owner, err := walauthority.New(walauthority.Config{Origin: wal.Owner.Origin, PeerURI: wal.Owner.PeerURI,
		PeerSPKISHA256: pin, Profile: wal.Profile, InstallationID: "iori-mvp", ClientCertificate: trust.Certificates[0],
		RootCAs: trust.RootCAs, Timeout: wal.Timeout.Value()})
	if err != nil {
		return nil, nil, err
	}
	return cfgDB, owner, nil
}

func distinctCNPGMigrationTransportKeys(baoPin [sha256.Size]byte, peers ...ownerhttp.Config) bool {
	if baoPin == ([sha256.Size]byte{}) {
		return false
	}
	pins := map[[sha256.Size]byte]bool{baoPin: true}
	for _, peer := range peers {
		if pins[peer.PeerSPKISHA256] || peer.PeerSPKISHA256 == ([sha256.Size]byte{}) {
			return false
		}
		pins[peer.PeerSPKISHA256] = true
	}
	return true
}

func runCNPGMigrationRevocations(ctx context.Context, run func(context.Context, int) error) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := run(attempt, dbordereffect.CNPGMigrationReconcileLimit)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "CNPG migration retirement pending", "error", err)
			}
			timer.Reset(10 * time.Second)
		}
	}
}

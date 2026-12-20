// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	cnpgMigrationStageMount            = "/var/run/iori/cnpg-migration-stage"
	cnpgMigrationStageAddress          = ":21444"
	cnpgMigrationStageHost             = "openbao-platform-controller.prt-openbao.svc.cluster.local"
	cnpgMigrationStageServerURI        = "spiffe://iori-kind.local/owners/openbao-platform-database"
	cnpgMigrationStageCallerURI        = "spiffe://iori-kind.local/database-workload/verifier"
	cnpgMigrationStageDatabaseHost     = "iori-postgres-rw.prt-iori.svc"
	cnpgMigrationStageDatabaseLogin    = "iori_job_migration_reader"
	cnpgMigrationStageDatabaseSubject  = "openbao_platform_controller"
	cnpgMigrationStageDatabaseV2Mount  = "/var/run/iori/database-v2"
	cnpgMigrationStageKubernetesToken  = "/var/run/iori/kind-identity/kubernetes/token"
	cnpgMigrationStageOperationTimeout = 3 * time.Second
	cnpgMigrationStageRequestTimeout   = 9 * time.Second
)

type assignmentCNPGMigrationStageProfile struct {
	Version                 int    `json:"version"`
	InstallationID          string `json:"installationId"`
	PeerSPKISHA256          string `json:"peerSpkiSha256"`
	OpenBaoServerSPKISHA256 string `json:"openBaoServerSpkiSha256"`
	WALPeerSPKISHA256       string `json:"walPeerSpkiSha256"`
}

// OpenAssignmentCNPGMigrationStage reads the local immutable installation
// profile and opens the exact control journal as the certificate-only reader.
func OpenAssignmentCNPGMigrationStage(ctx context.Context, path string) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var profile assignmentCNPGMigrationStageProfile
	if err := decodeStrictJSON(raw, &profile, "migration stage installation profile"); err != nil {
		return nil, nil, err
	}
	caller, openBaoPin, walPin, err := profile.pins()
	if err != nil {
		return nil, nil, err
	}
	podName, podUID := os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID")
	if podName == "" || !jwsv1.ValidJTI(podUID) {
		return nil, nil, dborderowner.ErrInvalid
	}
	listener := ControllerListener{Address: cnpgMigrationStageAddress,
		CertificateFile: cnpgMigrationStageDatabaseV2Mount + "/server.crt", KeyFile: cnpgMigrationStageDatabaseV2Mount + "/server.key",
		ClientCAFile: cnpgMigrationStageDatabaseV2Mount + "/proxy-client-ca.crt"}
	server, err := ownerListener(listener, "CNPG migration stage", cnpgMigrationStageOperationTimeout)
	if err != nil {
		return nil, nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || leaf.VerifyHostname(cnpgMigrationStageHost) != nil || !ownerhttp.MatchesPeerURI(leaf, cnpgMigrationStageServerURI) ||
		!validCNPGMigrationStageLeaf(leaf, x509.ExtKeyUsageServerAuth) {
		return nil, nil, dborderowner.ErrDenied
	}
	serverKey := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if serverKey == caller.SPKISHA256 || serverKey == openBaoPin || serverKey == walPin {
		return nil, nil, dborderowner.ErrDenied
	}
	wal, err := profile.openWAL(walPin)
	if err != nil {
		return nil, nil, err
	}
	database, err := cnpgMigrationStageDatabase(MTLS{CertificateFile: cnpgMigrationStageMount + "/postgres-client.crt",
		KeyFile: cnpgMigrationStageMount + "/postgres-client.key", CAFile: cnpgMigrationStageMount + "/postgres-ca.crt"})
	if err != nil {
		return nil, nil, err
	}
	caFile := cnpgMigrationStageDatabaseV2Mount + "/openbao-root.crt"
	roots, err := LoadRoots(caFile)
	if err != nil {
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	journal, err := dbordereffect.OpenCNPGMigrationLeaseReaderPostgres(startup, database, wal)
	if err != nil {
		return nil, nil, err
	}
	login := kindidentity.CNPGMigrationStagePlatformLogin{
		InstallationID: profile.InstallationID, ServerSPKISHA256: openBaoPin, ReadTokenFile: cnpgMigrationStageMount + "/reader-token",
		Projection: kindidentity.DatabaseOfferReadConfig{OpenBaoOrigin: databaseOpenBaoOrigin, OpenBaoCAFile: caFile,
			KubernetesTokenFile: cnpgMigrationStageKubernetesToken, OfferTokenFile: cnpgMigrationStageMount + "/issuer-token",
			PodName: podName, PodUID: podUID},
	}
	holderEnabled := os.Getenv(kindidentity.CNPGMigrationHolderEnabledEnv) == "true"
	if holderEnabled {
		if err := journal.ConfirmHolderStageSource(startup); err != nil {
			journal.Close()
			return nil, nil, err
		}
		login.HolderReadToken = cnpgMigrationStageMount + "/holder-reader-token"
		login.HolderWriteToken = cnpgMigrationStageMount + "/holder-writer-token"
	}
	issuer, err := dbordereffect.NewCNPGMigrationStageIssuer(dbordereffect.CNPGMigrationStageIssuerConfig{
		InstallationID: profile.InstallationID, RootCAs: roots, ServerSPKISHA256: openBaoPin, Timeout: cnpgMigrationStageOperationTimeout,
		Vault: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: kindidentity.CNPGMigrationStageVaultNamespace,
			KVMount: dbordereffect.CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		ReadLease: journal.ReadLease, Credentials: login.Credential,
	})
	if err != nil {
		journal.Close()
		return nil, nil, err
	}
	lifetime, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	if holderEnabled {
		go func() {
			defer close(done)
			reconcileCNPGMigrationHolderStage(lifetime, journal, issuer)
		}()
	} else {
		close(done)
	}
	release := func() {
		stop()
		<-done
		issuer.Close()
		journal.Close()
	}
	handler, err := NewAssignmentCNPGMigrationStageHandler(caller, func(ctx context.Context,
		claim dbordereffect.CNPGMigrationStageClaim,
	) (dbordereffect.CNPGMigrationStageGrant, error) {
		if claim.RecipientUID != "" && !holderEnabled {
			return dbordereffect.CNPGMigrationStageGrant{}, dborderowner.ErrDenied
		}
		return issuer.Issue(ctx, claim)
	})
	if err != nil {
		release()
		return nil, nil, err
	}
	readback := cnpgMigrationLeaseReadbackHandler(caller, journal.ReadLease)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == AssignmentCNPGMigrationLeaseReadbackPath {
			readback.ServeHTTP(w, r)
			return
		}
		attempt, cancel := context.WithTimeout(r.Context(), cnpgMigrationStageRequestTimeout)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(attempt))
	})
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if !databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, &state) || !ownerhttp.PeerValidAt(state, time.Now()) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	server.SetKeepAlivesEnabled(false)
	return server, release, nil
}

func reconcileCNPGMigrationHolderStage(ctx context.Context, journal *dbordereffect.CNPGMigrationLeaseReaderPostgres,
	issuer *dbordereffect.CNPGMigrationStageIssuer,
) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	cursor := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			read, stop := context.WithTimeout(ctx, 3*time.Second)
			pending, err := journal.PendingHolderStages(read, cursor, 8)
			stop()
			if err == nil {
				for _, work := range pending {
					attempt, cancel := context.WithTimeout(ctx, 8*time.Second)
					_ = issuer.EnsureHolderRead(attempt, work.Lease, work.RecipientUID)
					cancel()
					cursor = work.DecisionID
				}
				if len(pending) < 8 {
					cursor = ""
				}
			}
			timer.Reset(500 * time.Millisecond)
		}
	}
}

func (p assignmentCNPGMigrationStageProfile) pins() (AssignmentDatabaseQualificationPeer, [sha256.Size]byte, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	var none AssignmentDatabaseQualificationPeer
	caller, callerErr := ownerFingerprint(p.PeerSPKISHA256)
	openBao, openBaoErr := ownerFingerprint(p.OpenBaoServerSPKISHA256)
	wal, walErr := ownerFingerprint(p.WALPeerSPKISHA256)
	if p.Version != 1 || !jwsv1.ValidID(p.InstallationID) || callerErr != nil || openBaoErr != nil || walErr != nil ||
		caller == empty || openBao == empty || wal == empty || caller == openBao || caller == wal || openBao == wal {
		return none, empty, empty, dborderowner.ErrInvalid
	}
	return AssignmentDatabaseQualificationPeer{URI: cnpgMigrationStageCallerURI, SPKISHA256: caller}, openBao, wal, nil
}

func (p assignmentCNPGMigrationStageProfile) openWAL(pin [sha256.Size]byte) (*walauthority.Client, error) {
	trust, err := (MTLS{CertificateFile: cnpgMigrationStageDatabaseV2Mount + "/client.crt",
		KeyFile: cnpgMigrationStageDatabaseV2Mount + "/client.key", CAFile: cnpgMigrationStageDatabaseV2Mount + "/backend-servers-ca.crt"}).Load()
	if err != nil {
		return nil, err
	}
	leaf := trust.Certificates[0].Leaf
	if !validCNPGMigrationStageLeaf(leaf, x509.ExtKeyUsageClientAuth) || !ownerhttp.MatchesPeerURI(leaf, walauthority.MigrationStageIssuerURI) {
		return nil, dborderowner.ErrDenied
	}
	return walauthority.New(walauthority.Config{InstallationID: p.InstallationID, Profile: walauthority.ProfileKindSingleNode,
		Origin: installationProxyWALOrigin, PeerURI: installationProxyServerURI, PeerSPKISHA256: pin,
		ClientCertificate: trust.Certificates[0], RootCAs: trust.RootCAs, Timeout: cnpgMigrationStageOperationTimeout})
}

func cnpgMigrationStageDatabase(files MTLS) (*pgxpool.Config, error) {
	roots, err := LoadRoots(files.CAFile)
	if err != nil {
		return nil, err
	}
	readClient := func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		pair, err := loadAdmissionKeyPair(files.CertificateFile, files.KeyFile)
		leaf := pair.Leaf
		if err != nil || !validCNPGMigrationStageLeaf(leaf, x509.ExtKeyUsageClientAuth) || leaf.Subject.CommonName != cnpgMigrationStageDatabaseSubject {
			return nil, dborderowner.ErrDenied
		}
		return &pair, nil
	}
	if _, err := readClient(nil); err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig("host=" + cnpgMigrationStageDatabaseHost + " port=5432 dbname=iori user=" + cnpgMigrationStageDatabaseLogin +
		" sslmode=disable passfile=/dev/null connect_timeout=3 require_auth=none target_session_attrs=read-write")
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	config.ConnConfig.Password = ""
	config.ConnConfig.Fallbacks = nil
	config.ConnConfig.RuntimeParams = nil
	config.ConnConfig.TLSConfig = &tls.Config{ServerName: cnpgMigrationStageDatabaseHost, RootCAs: roots, MinVersion: tls.VersionTLS12,
		GetClientCertificate: readClient}
	config.MaxConns, config.MinConns, config.MinIdleConns = 3, 0, 0
	return config, nil
}

func validCNPGMigrationStageLeaf(leaf *x509.Certificate, usage x509.ExtKeyUsage) bool {
	now := time.Now()
	return leaf != nil && !leaf.IsCA && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) &&
		slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{usage}) && len(leaf.UnknownExtKeyUsage) == 0
}

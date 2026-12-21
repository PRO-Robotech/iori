// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

// AssignmentDatabaseQualificationReadProfile names the installed read-only
// SQL material and the independently enrolled capture proof key.
type AssignmentDatabaseQualificationReadProfile struct {
	Timeout              Duration                                         `json:"timeout"`
	SQL                  AssignmentDatabaseQualificationSQLConfig         `json:"sql"`
	CapturePublicKeyFile string                                           `json:"capturePublicKeyFile"`
	Migration            *AssignmentCNPGMigrationQualificationReadProfile `json:"migration,omitempty"`
}

func (p AssignmentDatabaseQualificationReadProfile) load(cnpg *AssignmentDatabaseCNPG, registry dborderbridge.InstallationRegistry,
	wal store.WALAuthority,
) (AssignmentDatabaseQualificationReadConfig, error) {
	if cnpg == nil || (p.Migration != nil && cnpg.file.Mode != assignmentCNPGNativeMode) ||
		p.Timeout.Value() <= 0 || p.Timeout.Value() > qualificationMaxTimeout || !p.SQL.valid() ||
		!distinctAssignmentDatabaseFiles([]string{cnpg.file.ApprovalPublicKeyFile, cnpg.file.Kubernetes.TokenFile,
			cnpg.file.Kubernetes.CAFile, p.SQL.Directory.DSNFile, p.SQL.Connection.DSNFile}, p.CapturePublicKeyFile) {
		return AssignmentDatabaseQualificationReadConfig{}, dborderowner.ErrInvalid
	}
	key, err := loadD5LeasePublicKey(p.CapturePublicKeyFile)
	if err != nil {
		return AssignmentDatabaseQualificationReadConfig{}, dborderowner.ErrUnavailable
	}
	read := AssignmentDatabaseQualificationReadConfig{CNPG: cnpg, Registry: registry, SQL: &p.SQL,
		WAL: wal, CapturePublicKey: key, Timeout: p.Timeout.Value()}
	if p.Migration != nil {
		read.Migration, err = p.Migration.load(p.Timeout.Value())
		if err != nil {
			return AssignmentDatabaseQualificationReadConfig{}, err
		}
	}
	return read, nil
}

// AssignmentDatabaseQualificationEndpoint identifies one distinct role on a
// protected HTTPS listener. Owner supplies the installed client pair and CA.
type AssignmentDatabaseQualificationEndpoint struct {
	Owner          ReadOwner `json:"owner"`
	PeerSPKISHA256 string    `json:"peerSpkiSha256"`
}

func (p AssignmentDatabaseQualificationEndpoint) load(timeout time.Duration) (ownerhttp.Config, error) {
	pin, err := databaseDirectoryPeerFingerprint(p.Owner.PeerURI, p.PeerSPKISHA256)
	if err != nil {
		return ownerhttp.Config{}, err
	}
	transport, _, err := loadControllerEndpoint(p.Owner, timeout)
	if err != nil {
		return ownerhttp.Config{}, dborderowner.ErrUnavailable
	}
	transport.PeerSPKISHA256 = pin
	return transport, nil
}

// AssignmentDatabaseQualificationInstallerProfile is the writer's public
// enrollment. It supplies no authority to sign or to submit dry runs.
type AssignmentDatabaseQualificationInstallerProfile struct {
	Read   AssignmentDatabaseQualificationReadProfile `json:"read"`
	Issuer AssignmentDatabaseQualificationEndpoint    `json:"issuer"`
}

func (p AssignmentDatabaseQualificationInstallerProfile) Open(cnpg *AssignmentDatabaseCNPG, registry dborderbridge.InstallationRegistry,
	wal store.WALAuthority,
) (*AssignmentDatabaseQualificationInstaller, error) {
	read, err := p.Read.load(cnpg, registry, wal)
	if err != nil {
		return nil, err
	}
	transport, err := p.Issuer.load(read.Timeout)
	if err != nil {
		return nil, err
	}
	client, err := NewAssignmentDatabaseQualificationClient(registry.InstallationID, cnpg.approvalKey, transport)
	if err != nil {
		return nil, err
	}
	return NewAssignmentDatabaseQualificationInstaller(read, client)
}

type qualificationPeerFile struct {
	URI        string `json:"peerUri"`
	SPKISHA256 string `json:"peerSpkiSha256"`
}

func (p qualificationPeerFile) peer() (AssignmentDatabaseQualificationPeer, error) {
	pin, err := databaseDirectoryPeerFingerprint(p.URI, p.SPKISHA256)
	return AssignmentDatabaseQualificationPeer{URI: p.URI, SPKISHA256: pin}, err
}

func mountQualificationAuthority(server *http.Server, path string, caller AssignmentDatabaseQualificationPeer, handler http.Handler) error {
	if server == nil || server.Handler == nil || handler == nil || server.TLSConfig == nil ||
		server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil ||
		server.TLSConfig.VerifyConnection == nil || server.TLSConfig.GetConfigForClient != nil || len(server.TLSConfig.Certificates) != 1 {
		return dborderowner.ErrInvalid
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || !ownerhttp.ValidPeerURI(caller.URI) || caller.SPKISHA256 == ([sha256.Size]byte{}) ||
		ownerhttp.MatchesPeerURI(leaf, caller.URI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
		return dborderowner.ErrDenied
	}
	tlsConfig := server.TLSConfig.Clone()
	verify := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, &state) {
			return nil
		}
		return verify(state)
	}
	base := server.Handler
	server.TLSConfig = tlsConfig
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			handler.ServeHTTP(w, r)
			return
		}
		base.ServeHTTP(w, r)
	})
	return nil
}

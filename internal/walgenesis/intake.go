// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	observerLogin = "iori_wal_observer"
	consumerLogin = "iori_wal_genesis_consumer"
	intakeDB      = "iori"
	intakePort    = "5432"
	readIntakeSQL = `SELECT admission_uid, installation_id, nonce, system_identifier, database_oid, timeline,
		intake_state, consume_receipt, publication_started, server_address, recovery, insert_lsn, flush_lsn FROM iori_wal_genesis.read_intake()`
)

const IntakeSpent IntakeState = "spent"

type IntakePeer struct {
	Database          *pgxpool.Config
	Topology          walauthority.CNPGTopology
	Identity          walauthority.PeerIdentity
	CertificateSHA256 [sha256.Size]byte
}

type IntakeRead struct {
	Marker             Marker
	State              IntakeState
	ConsumeReceipt     string
	PublicationStarted bool
	ServerAddress      string
	Recovery           bool
	InsertLSN          string
	FlushLSN           string
}

// ReadIntake uses only the narrow observer projection on a pinned physical
// instance. On the standby the insert and flush LSN fields are empty.
func ReadIntake(ctx context.Context, peer IntakePeer) (IntakeRead, error) {
	conn, err := connectIntake(ctx, peer, observerLogin)
	if err != nil {
		return IntakeRead{}, err
	}
	defer conn.db.Close(ctx)
	return conn.read(ctx)
}

type intakeConnection struct {
	db          *pgx.Conn
	address     string
	standby     bool
	fingerprint [sha256.Size]byte
	clientChain []*x509.Certificate
}

func connectIntake(ctx context.Context, peer IntakePeer, login string) (*intakeConnection, error) {
	if !peer.Topology.Valid() || peer.Database == nil || peer.Database.ConnConfig == nil || peer.Database.BeforeConnect != nil ||
		peer.CertificateSHA256 == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("%w: SQL intake configuration", ErrUnproven)
	}
	config := peer.Database.ConnConfig.Copy()
	tlsConfig := config.TLSConfig
	if config.User != login || config.Database != intakeDB || config.Port != 5432 || len(config.Fallbacks) != 0 ||
		tlsConfig == nil || tlsConfig.InsecureSkipVerify || tlsConfig.ServerName != config.Host || tlsConfig.RootCAs == nil ||
		tlsConfig.RootCAs.Equal(x509.NewCertPool()) {
		return nil, fmt.Errorf("%w: SQL intake identity", ErrUnproven)
	}
	instance, service := peer.Topology.Primary, peer.Topology.ClusterName+"-rw"
	standby := peer.Identity == peer.Topology.Standby.PeerIdentity
	if standby {
		instance, service = peer.Topology.Standby, peer.Topology.ClusterName+"-ro"
	}
	address := instance.PodIP.String()
	if peer.Identity != instance.PeerIdentity || !intakeHostname(config.Host, service, peer.Topology.Namespace, address) {
		return nil, fmt.Errorf("%w: SQL intake destination", ErrUnproven)
	}
	chain, ok := intakeClientChain(tlsConfig)
	if !ok {
		return nil, fmt.Errorf("%w: SQL intake client certificate", ErrUnproven)
	}
	tlsConfig.RootCAs = tlsConfig.RootCAs.Clone()
	tlsConfig.MinVersion = max(tlsConfig.MinVersion, tls.VersionTLS12)
	priorVerify := tlsConfig.VerifyConnection
	fingerprint := peer.CertificateSHA256
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].Raw) != fingerprint {
			return ErrUnproven
		}
		if priorVerify != nil {
			return priorVerify(state)
		}
		return nil
	}
	bindIntakeDial(config, address)
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("%w: SQL intake connection", ErrUnproven)
	}
	return &intakeConnection{db: db, address: address, standby: standby, fingerprint: fingerprint, clientChain: chain}, nil
}

func intakeHostname(host, service, namespace, address string) bool {
	qualified := service + "." + namespace
	return host == address || host == service || host == qualified || host == qualified+".svc" ||
		strings.HasPrefix(host, qualified+".svc.")
}

func bindIntakeDial(config *pgx.ConnConfig, address string) {
	host, destination := config.Host, net.JoinHostPort(address, intakePort)
	config.LookupFunc = func(_ context.Context, lookup string) ([]string, error) {
		if lookup != host {
			return nil, ErrUnproven
		}
		return []string{address}, nil
	}
	config.DialFunc = func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != destination {
			return nil, ErrUnproven
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
}

func intakeClientChain(config *tls.Config) ([]*x509.Certificate, bool) {
	if config.GetClientCertificate != nil || len(config.Certificates) > 1 {
		return nil, false
	}
	if len(config.Certificates) == 0 {
		return nil, true
	}
	if len(config.Certificates[0].Certificate) == 0 {
		return nil, false
	}
	chain := make([]*x509.Certificate, 0, len(config.Certificates[0].Certificate))
	for _, raw := range config.Certificates[0].Certificate {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, false
		}
		chain = append(chain, cert)
	}
	return chain, true
}

func validIntakeTLS(state tls.ConnectionState, fingerprint [sha256.Size]byte, client []*x509.Certificate) bool {
	now := time.Now()
	return ownerhttp.PeerValidAt(state, now) && sha256.Sum256(state.PeerCertificates[0].Raw) == fingerprint &&
		(len(client) == 0 || ownerhttp.CertificateChainValidAt(client, now))
}

func (p *intakeConnection) validSession() bool {
	socket, ok := p.db.PgConn().Conn().(*tls.Conn)
	return ok && socket.RemoteAddr().String() == net.JoinHostPort(p.address, intakePort) &&
		validIntakeTLS(socket.ConnectionState(), p.fingerprint, p.clientChain)
}

func (p *intakeConnection) read(ctx context.Context) (IntakeRead, error) {
	if !p.validSession() {
		return IntakeRead{}, fmt.Errorf("%w: SQL intake TLS session", ErrUnproven)
	}
	rows, err := p.db.Query(ctx, readIntakeSQL)
	if err != nil {
		return IntakeRead{}, fmt.Errorf("%w: SQL intake read", ErrUnproven)
	}
	result, err := pgx.CollectExactlyOneRow(rows, scanIntake)
	if err != nil || !p.validSession() || result.ServerAddress != p.address || result.Recovery != p.standby {
		return IntakeRead{}, fmt.Errorf("%w: SQL intake readback", ErrUnproven)
	}
	return result, nil
}

func scanIntake(row pgx.CollectableRow) (IntakeRead, error) {
	var result IntakeRead
	var oid int64
	m := &result.Marker
	if err := row.Scan(&m.AdmissionUID, &m.InstallationID, &m.Nonce, &m.SystemIdentifier, &oid, &m.Timeline,
		&result.State, &result.ConsumeReceipt, &result.PublicationStarted, &result.ServerAddress, &result.Recovery, &result.InsertLSN, &result.FlushLSN); err != nil || oid < 1 || oid > 1<<32-1 {
		return IntakeRead{}, ErrUnproven
	}
	m.DatabaseOID = uint32(oid)
	if !validUID(m.AdmissionUID) || !visible(m.InstallationID, 128) || !m.valid(Record{UID: m.AdmissionUID, InstallationID: m.InstallationID}) ||
		!validIntakeReceipt(result.State, result.ConsumeReceipt) || (result.PublicationStarted && result.State != IntakeSpent) {
		return IntakeRead{}, ErrUnproven
	}
	if (result.Recovery && (result.InsertLSN != "" || result.FlushLSN != "")) ||
		(!result.Recovery && (walPosition(result.InsertLSN) == 0 || walPosition(result.FlushLSN) == 0)) {
		return IntakeRead{}, ErrUnproven
	}
	return result, nil
}

func validIntakeReceipt(state IntakeState, digest string) bool {
	return (state == IntakeUnspent && digest == "") || (state == IntakeSpent && hexProof(digest))
}

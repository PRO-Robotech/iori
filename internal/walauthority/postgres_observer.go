// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

// PostgresPeerConfig binds an independently addressed PostgreSQL server to its
// SQL listener certificate and, if it is used as a standby, its WAL client.
type PostgresPeerConfig struct {
	Database          *pgxpool.Config
	CertificateSHA256 [sha256.Size]byte
	ReplicationClient ReplicationClient
}

// ReplicationClient uses PostgreSQL's complete pg_stat_ssl DN display format.
// The deployment assigns a unique issuer and serial to every WAL client.
type ReplicationClient struct {
	Role, SubjectDN, IssuerDN, Serial string
}

type postgresPeer struct {
	pool        *pgxpool.Pool
	host        string
	port        uint16
	walClient   ReplicationClient
	clientChain []*x509.Certificate
}

// PostgresObserver reads a pinned primary and a separately pinned physical
// standby through the narrow SQL projections installed by the operator.
type PostgresObserver struct {
	peers       map[PeerIdentity]postgresPeer
	maxReplyAge time.Duration
}

var (
	_                   StreamObserver = (*PostgresObserver)(nil)
	errPostgresUnproven                = errors.New("authenticated PostgreSQL stream unavailable")
)

// NewPostgresObserver takes ownership of the pools it opens. The connections
// use installation-selected direct destinations and never follow SQL fallbacks.
func NewPostgresObserver(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration) (*PostgresObserver, error) {
	if len(peers) < 2 || maxReplyAge <= 0 || maxReplyAge > time.Minute {
		return nil, errInvalidConfig
	}
	observer := &PostgresObserver{peers: make(map[PeerIdentity]postgresPeer, len(peers)), maxReplyAge: maxReplyAge}
	certificates := make(map[[sha256.Size]byte]bool, len(peers))
	type replicationCertificate struct{ issuer, serial string }
	replicationCertificates := make(map[replicationCertificate]bool, len(peers))
	for identity, peer := range peers {
		if !wireID.MatchString(string(identity)) || !peer.valid() || certificates[peer.CertificateSHA256] {
			observer.Close()
			return nil, errInvalidConfig
		}
		certificates[peer.CertificateSHA256] = true
		if peer.ReplicationClient != (ReplicationClient{}) {
			key := replicationCertificate{peer.ReplicationClient.IssuerDN, peer.ReplicationClient.Serial}
			if replicationCertificates[key] {
				observer.Close()
				return nil, errInvalidConfig
			}
			replicationCertificates[key] = true
		}
		database := peer.Database.Copy()
		tlsConfig := database.ConnConfig.TLSConfig.Clone()
		tlsConfig.RootCAs = tlsConfig.RootCAs.Clone()
		tlsConfig.MinVersion = max(tlsConfig.MinVersion, tls.VersionTLS12)
		clientChain, valid := postgresClientChain(tlsConfig)
		if !valid {
			observer.Close()
			return nil, errInvalidConfig
		}
		prior := tlsConfig.VerifyConnection
		fingerprint := peer.CertificateSHA256
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				sha256.Sum256(state.PeerCertificates[0].Raw) != fingerprint {
				return errPostgresUnproven
			}
			if prior != nil {
				return prior(state)
			}
			return nil
		}
		database.ConnConfig.TLSConfig = tlsConfig
		pool, err := pgxpool.NewWithConfig(ctx, database)
		if err != nil {
			observer.Close()
			return nil, errPostgresUnproven
		}
		observer.peers[identity] = postgresPeer{
			pool: pool, host: database.ConnConfig.Host, port: database.ConnConfig.Port, walClient: peer.ReplicationClient,
			clientChain: clientChain,
		}
	}
	return observer, nil
}

func (p PostgresPeerConfig) valid() bool {
	if p.Database == nil || p.Database.ConnConfig == nil || p.CertificateSHA256 == ([sha256.Size]byte{}) ||
		p.Database.BeforeConnect != nil {
		return false
	}
	c := p.Database.ConnConfig
	t := c.TLSConfig
	if t == nil || t.InsecureSkipVerify || t.RootCAs == nil || t.RootCAs.Equal(x509.NewCertPool()) ||
		t.ServerName == "" || t.ServerName != c.Host || c.Port == 0 || len(c.Fallbacks) != 0 {
		return false
	}
	return p.ReplicationClient == (ReplicationClient{}) || p.ReplicationClient.valid()
}

func (i ReplicationClient) valid() bool {
	serial, ok := new(big.Int).SetString(i.Serial, 10)
	return ok && serial.Sign() > 0 && serial.BitLen() <= 160 && serial.String() == i.Serial &&
		len(i.Role) > 0 && len(i.Role) <= 63 && len(i.SubjectDN) > 0 && len(i.SubjectDN) < 63 &&
		len(i.IssuerDN) > 0 && len(i.IssuerDN) < 63
}

func postgresClientChain(config *tls.Config) ([]*x509.Certificate, bool) {
	if len(config.Certificates) == 0 && config.GetClientCertificate == nil {
		return nil, true
	}
	if len(config.Certificates) != 1 || config.GetClientCertificate != nil || len(config.Certificates[0].Certificate) == 0 {
		return nil, false
	}
	var result []*x509.Certificate
	for _, raw := range config.Certificates[0].Certificate {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, false
		}
		result = append(result, cert)
	}
	return result, true
}

func (o *PostgresObserver) Close() {
	for _, peer := range o.peers {
		peer.pool.Close()
	}
}

type streamSample struct {
	primary      store.Primary
	pid          int32
	backendStart time.Time
	application  string
	client       ReplicationClient
	flush        string
	replyTime    time.Time
}

func (p postgresPeer) readSender(ctx context.Context, channel string) (streamSample, error) {
	const query = `SELECT node_name, system_id, timeline, server_address, recovery, synchronous_standby_names,
			fsync, full_page_writes, pid, backend_start, application_name, replication_role, client_dn,
			issuer_dn, client_serial, flush_lsn, reply_time
		FROM iori_wal_observation.primary_stream($1)`
	var sample streamSample
	s, c := &sample.primary, &sample.client
	err := p.readProjection(ctx, query, channel, &s.NodeName, &s.SystemIdentifier, &s.Timeline, &s.ServerAddress,
		&s.Recovery, &s.SynchronousStandbyNames, &s.FSYNC, &s.FullPageWrites, &sample.pid, &sample.backendStart,
		&sample.application, &c.Role, &c.SubjectDN, &c.IssuerDN, &c.Serial, &sample.flush, &sample.replyTime)
	return sample, err
}

func (o *PostgresObserver) ObserveStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	primary, primaryOK := o.peers[a.PrimaryPeerIdentity]
	standby, standbyOK := o.peers[a.Standby.PeerIdentity]
	if !primaryOK || !standbyOK || !a.validGrant() || standby.walClient == (ReplicationClient{}) {
		return nil, errPostgresUnproven
	}
	before, err := primary.readSender(ctx, a.Standby.Channel)
	if err != nil || before.primary != a.Primary || before.client != standby.walClient || before.application != a.Standby.ApplicationName {
		return nil, errPostgresUnproven
	}
	const receiver = `SELECT system_id, timeline, source_host, source_port, flush_lsn, last_message
		FROM iori_wal_observation.standby_stream($1)`
	var systemID, timeline, sourceHost, receiverFlush string
	var sourcePort int32
	var lastMessage time.Time
	if err := standby.readProjection(ctx, receiver, a.Standby.Channel,
		&systemID, &timeline, &sourceHost, &sourcePort, &receiverFlush, &lastMessage,
	); err != nil || systemID != a.Primary.SystemIdentifier || timeline != a.Primary.Timeline ||
		sourceHost != primary.host || sourcePort != int32(primary.port) {
		return nil, errPostgresUnproven
	}
	after, err := primary.readSender(ctx, a.Standby.Channel)
	now := time.Now()
	if err != nil || ctx.Err() != nil || before.pid != after.pid || !before.backendStart.Equal(after.backendStart) ||
		after.primary != before.primary || after.client != before.client || after.application != before.application ||
		!o.fresh(now, after.replyTime) || !o.fresh(now, lastMessage) {
		return nil, errPostgresUnproven
	}
	senderLSN, receiverLSN := parseLSN(after.flush), parseLSN(receiverFlush)
	if senderLSN == 0 || receiverLSN == 0 || senderLSN < parseLSN(before.flush) {
		return nil, errPostgresUnproven
	}
	flush := receiverFlush
	if senderLSN < receiverLSN {
		flush = after.flush
	}
	return []StreamObservation{{
		ObservedAt: now, Generation: a.Generation, Primary: after.primary, PrimaryPeerIdentity: a.PrimaryPeerIdentity,
		StandbyPeerIdentity: a.Standby.PeerIdentity, ApplicationName: after.application, Channel: a.Standby.Channel,
		SystemIdentifier: systemID, Timeline: timeline, FlushLSN: flush,
		SenderPID: after.pid, SenderStartedAt: after.backendStart,
	}}, nil
}

func (o *PostgresObserver) fresh(now, sampled time.Time) bool {
	return !sampled.After(now.Add(clockSkew)) && !sampled.Before(now.Add(-o.maxReplyAge))
}

func (p postgresPeer) readProjection(ctx context.Context, query, channel string, destinations ...any) error {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	tlsConn, ok := conn.Conn().PgConn().Conn().(*tls.Conn)
	if !ok || !p.validSession(tlsConn.ConnectionState(), time.Now()) {
		return errPostgresUnproven
	}
	rows, err := conn.Query(ctx, query, channel)
	if err != nil {
		return err
	}
	_, err = pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (struct{}, error) {
		return struct{}{}, row.Scan(destinations...)
	})
	if err == nil && !p.validSession(tlsConn.ConnectionState(), time.Now()) {
		return errPostgresUnproven
	}
	return err
}

func (p postgresPeer) validSession(state tls.ConnectionState, now time.Time) bool {
	return ownerhttp.PeerValidAt(state, now) &&
		(len(p.clientChain) == 0 || ownerhttp.CertificateChainValidAt(p.clientChain, now))
}

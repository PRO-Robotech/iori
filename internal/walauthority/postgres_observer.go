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
	profile     Profile
	cnpg        *cnpgObserver
	refresh     *kindAddressRefresh
}

var (
	_                   StreamObserver          = (*PostgresObserver)(nil)
	_                   readinessStreamObserver = (*PostgresObserver)(nil)
	errPostgresUnproven                         = errors.New("authenticated PostgreSQL stream unavailable")
)

const cliLoginObservationTimeout = 50 * time.Millisecond

// NewPostgresObserver takes ownership of the pools it opens. The connections
// use installation-selected direct destinations and never follow SQL fallbacks.
func NewPostgresObserver(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration) (*PostgresObserver, error) {
	return newPostgresObserver(ctx, peers, maxReplyAge, nil, ProfileProduction)
}

// NewCNPGPostgresObserver allows the stock shared CNPG SQL certificate only
// with an enrolled topology and a fresh authenticated Kubernetes reader.
func NewCNPGPostgresObserver(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration,
	topology CNPGTopology, reader CNPGTopologyReader,
) (*PostgresObserver, error) {
	return NewCNPGPostgresObserverForProfile(ctx, peers, maxReplyAge, topology, reader, ProfileProduction)
}

// NewCNPGPostgresObserverForProfile binds CNPG stream observation to the
// installed admission profile.
func NewCNPGPostgresObserverForProfile(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration,
	topology CNPGTopology, reader CNPGTopologyReader, profile Profile,
) (*PostgresObserver, error) {
	primary, primaryOK := peers[topology.Primary.PeerIdentity]
	standby, standbyOK := peers[topology.Standby.PeerIdentity]
	if !profile.Valid() || !topology.Valid() || reader == nil || len(peers) != 2 || !primaryOK || !standbyOK ||
		primary.CertificateSHA256 != standby.CertificateSHA256 || standby.ReplicationClient.Role != "streaming_replica" {
		return nil, errInvalidConfig
	}
	return newPostgresObserver(ctx, peers, maxReplyAge, &cnpgObserver{topology: topology, reader: reader}, profile)
}

func newPostgresObserver(ctx context.Context, peers map[PeerIdentity]PostgresPeerConfig, maxReplyAge time.Duration,
	cnpg *cnpgObserver, profile Profile,
) (*PostgresObserver, error) {
	if len(peers) < 2 || maxReplyAge <= 0 || maxReplyAge > time.Minute {
		return nil, errInvalidConfig
	}
	observer := &PostgresObserver{peers: make(map[PeerIdentity]postgresPeer, len(peers)), maxReplyAge: maxReplyAge, profile: profile, cnpg: cnpg}
	certificates := make(map[[sha256.Size]byte]bool, len(peers))
	type replicationCertificate struct{ issuer, serial string }
	replicationCertificates := make(map[replicationCertificate]bool, len(peers))
	for identity, peer := range peers {
		if !wireID.MatchString(string(identity)) || !peer.valid() || (cnpg == nil && certificates[peer.CertificateSHA256]) {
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
		if cnpg != nil && !cnpg.topology.configureDial(database, identity) {
			observer.Close()
			return nil, errInvalidConfig
		}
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
	if o.refresh != nil {
		o.refresh.close()
	}
	for _, peer := range o.peers {
		peer.pool.Close()
	}
}

type streamSample struct {
	primary             store.Primary
	pid                 int32
	backendStart        time.Time
	application         string
	client              ReplicationClient
	flush               string
	replyTime           time.Time
	clientAddress       string
	cliLoginDatabaseOID uint32
	cliLoginObservedAt  time.Time
}

func (s streamSample) sameSender(other streamSample) bool {
	return s.pid == other.pid && s.backendStart.Equal(other.backendStart) &&
		s.primary == other.primary && s.client == other.client && s.application == other.application &&
		s.clientAddress == other.clientAddress
}

func (p postgresPeer) readSender(ctx context.Context, channel string, cnpg bool, readinessSender *streamSample) (streamSample, error) {
	const columns = `SELECT node_name, system_id, timeline, server_address, recovery, synchronous_standby_names,
			fsync, full_page_writes, pid, backend_start, application_name, replication_role, client_dn,
			issuer_dn, client_serial, flush_lsn, reply_time`
	query := columns + ` FROM iori_wal_observation.primary_stream($1)`
	var sample streamSample
	s, c := &sample.primary, &sample.client
	fields := []any{&s.NodeName, &s.SystemIdentifier, &s.Timeline, &s.ServerAddress,
		&s.Recovery, &s.SynchronousStandbyNames, &s.FSYNC, &s.FullPageWrites, &sample.pid, &sample.backendStart,
		&sample.application, &c.Role, &c.SubjectDN, &c.IssuerDN, &c.Serial, &sample.flush, &sample.replyTime}
	if cnpg {
		query = columns + `, client_address FROM iori_wal_observation.cnpg_primary_stream($1)`
		fields = append(fields, &sample.clientAddress)
	}
	var readCatalog func(*pgx.Conn, *tls.Conn)
	if readinessSender != nil {
		readCatalog = func(conn *pgx.Conn, tlsConn *tls.Conn) {
			if !readinessSender.sameSender(sample) || conn.Config().Database != "iori" {
				return
			}
			// Use the TLS session that just proved the admitted primary. A
			// catalog error only removes the optional CLI evidence.
			started := time.Now()
			oid := observeCLILoginDatabaseOID(ctx, conn)
			if oid != 0 && p.validSession(tlsConn.ConnectionState(), time.Now()) {
				sample.cliLoginDatabaseOID, sample.cliLoginObservedAt = oid, started
			}
		}
	}
	err := p.readProjection(ctx, query, channel, readCatalog, fields...)
	return sample, err
}

type receiverSample struct {
	systemID, timeline, sourceHost, flush, serverAddress string
	sourcePort                                           int32
	lastMessage                                          time.Time
}

func (p postgresPeer) readReceiver(ctx context.Context, channel string, cnpg bool) (receiverSample, error) {
	const columns = `SELECT system_id, timeline, source_host, source_port, flush_lsn, last_message`
	query := columns + ` FROM iori_wal_observation.standby_stream($1)`
	var sample receiverSample
	fields := []any{&sample.systemID, &sample.timeline, &sample.sourceHost, &sample.sourcePort, &sample.flush, &sample.lastMessage}
	if cnpg {
		query = columns + `, server_address FROM iori_wal_observation.cnpg_standby_stream($1)`
		fields = append(fields, &sample.serverAddress)
	}
	err := p.readProjection(ctx, query, channel, nil, fields...)
	return sample, err
}

func (o *PostgresObserver) ObserveStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	return o.observeStreams(ctx, a, false)
}

func (o *PostgresObserver) observeReadinessStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	return o.observeStreams(ctx, a, true)
}

func (o *PostgresObserver) observeStreams(ctx context.Context, a Admission, readiness bool) ([]StreamObservation, error) {
	if !a.validGrantFor(o.profile) || o.peers[a.PrimaryPeerIdentity].pool == nil ||
		o.peers[a.Standby.PeerIdentity].walClient == (ReplicationClient{}) {
		return nil, errPostgresUnproven
	}
	if o.cnpg == nil {
		return o.sampleStreams(ctx, a, readiness, nil)
	}
	// In the common case retain the exact enrolled endpoints and the two
	// existing object snapshots. Only the Kind runtime can re-prove a moved
	// pair, and only before a sample begins. A failed SQL proof is final.
	if o.cnpg.topology.matchesGrant(a) {
		before, err := o.cnpg.observe(ctx)
		if err == nil {
			return o.sampleStreams(ctx, a, readiness, func() bool {
				after, err := o.cnpg.observe(ctx)
				return err == nil && before == after
			})
		}
		// A failed API read is final. Starting a placement proof here would
		// add eight requests during an outage without evidence of a move.
		if err != ErrCNPGAddressChanged {
			return nil, errPostgresUnproven
		}
	}
	if !o.allowsKindAddressRefresh() || ctx.Err() != nil {
		return nil, errPostgresUnproven
	}
	return o.refresh.observe(ctx, a, o.cnpg.topology, a.Primary.ServerAddress, readiness)
}

func (o *PostgresObserver) sampleStreams(ctx context.Context, a Admission, readiness bool, recheck func() bool) ([]StreamObservation, error) {
	primary, standby := o.peers[a.PrimaryPeerIdentity], o.peers[a.Standby.PeerIdentity]
	isCNPG := o.cnpg != nil
	before, err := primary.readSender(ctx, a.Standby.Channel, isCNPG, nil)
	if err != nil || before.primary != a.Primary || before.client != standby.walClient || before.application != a.Standby.ApplicationName {
		return nil, errPostgresUnproven
	}
	sourceHost := primary.host
	if isCNPG {
		if !o.cnpg.topology.matchesSender(before) || parseLSN(before.flush) == 0 {
			return nil, errPostgresUnproven
		}
		sourceHost = o.cnpg.topology.readWriteService()
	}
	receiver, err := standby.readReceiver(ctx, a.Standby.Channel, isCNPG)
	if err != nil || receiver.systemID != a.Primary.SystemIdentifier || receiver.timeline != a.Primary.Timeline ||
		receiver.sourceHost != sourceHost || receiver.sourcePort != int32(primary.port) ||
		(isCNPG && receiver.serverAddress != o.cnpg.topology.Standby.PodIP.String()) {
		return nil, errPostgresUnproven
	}
	var readinessSender *streamSample
	if readiness {
		readinessSender = &before
	}
	after, err := primary.readSender(ctx, a.Standby.Channel, isCNPG, readinessSender)
	if err != nil || !before.sameSender(after) {
		return nil, errPostgresUnproven
	}
	if isCNPG && (recheck == nil || !recheck()) {
		return nil, errPostgresUnproven
	}
	now := time.Now()
	if ctx.Err() != nil || !o.fresh(now, after.replyTime) || !o.fresh(now, receiver.lastMessage) ||
		(isCNPG && !o.fresh(now, before.replyTime)) {
		return nil, errPostgresUnproven
	}
	senderLSN, receiverLSN := parseLSN(after.flush), parseLSN(receiver.flush)
	if senderLSN == 0 || receiverLSN == 0 || senderLSN < parseLSN(before.flush) {
		return nil, errPostgresUnproven
	}
	flush := receiver.flush
	if senderLSN < receiverLSN {
		flush = after.flush
	}
	return []StreamObservation{{
		ObservedAt: now, Generation: a.Generation, Primary: after.primary, PrimaryPeerIdentity: a.PrimaryPeerIdentity,
		StandbyPeerIdentity: a.Standby.PeerIdentity, ApplicationName: after.application, Channel: a.Standby.Channel,
		SystemIdentifier: receiver.systemID, Timeline: receiver.timeline, FlushLSN: flush,
		SenderPID: after.pid, SenderStartedAt: after.backendStart,
		CLILoginDatabaseOID: after.cliLoginDatabaseOID, CLILoginObservedAt: after.cliLoginObservedAt,
	}}, nil
}

func (o *PostgresObserver) fresh(now, sampled time.Time) bool {
	return !sampled.After(now.Add(clockSkew)) && !sampled.Before(now.Add(-o.maxReplyAge))
}

func (p postgresPeer) readProjection(ctx context.Context, query, channel string, after func(*pgx.Conn, *tls.Conn), destinations ...any) error {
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
	if err != nil {
		return err
	}
	if !p.validSession(tlsConn.ConnectionState(), time.Now()) {
		return errPostgresUnproven
	}
	if after != nil {
		after(conn.Conn(), tlsConn)
	}
	return nil
}

func observeCLILoginDatabaseOID(ctx context.Context, conn store.QueryRower) uint32 {
	// Reserve time for the topology and admission rechecks before publication.
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 2*cliLoginObservationTimeout {
		return 0
	}
	queryCtx, cancel := context.WithTimeout(ctx, cliLoginObservationTimeout)
	defer cancel()
	if queryCtx.Err() != nil {
		return 0
	}
	oid, err := store.ObserveCLILoginGrants(queryCtx, conn)
	if err != nil || queryCtx.Err() != nil {
		return 0
	}
	return oid
}

func (p postgresPeer) validSession(state tls.ConnectionState, now time.Time) bool {
	return ownerhttp.PeerValidAt(state, now) &&
		(len(p.clientChain) == 0 || ownerhttp.CertificateChainValidAt(p.clientChain, now))
}

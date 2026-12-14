// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	maxEtcdKeyBytes    = 1024
	maxEtcdRecordBytes = 16 << 10
)

// EtcdConfig binds the reader to one installation, persistent etcd key and
// cluster. ClusterID and endpoint MemberID use lowercase hexadecimal without
// padding, as reported by etcdctl endpoint status in table format. The reader
// certificate's common name must have read permission on exactly Key in etcd.
type EtcdConfig struct {
	InstallationID    string
	Key               string
	ClusterID         string
	Endpoints         []EtcdEndpoint
	RootCAs           *x509.CertPool
	ClientCertificate tls.Certificate
	Timeout           time.Duration
}

// EtcdEndpoint pins one direct member address (host:port), member ID and SHA-256
// of the server certificate's DER encoding. Each member uses a distinct leaf.
type EtcdEndpoint struct {
	Address           string
	MemberID          string
	CertificateSHA256 [sha256.Size]byte
}

type etcdMember struct {
	id   uint64
	conn *grpc.ClientConn
	read func(context.Context, *etcdserverpb.RangeRequest, ...grpc.CallOption) (*etcdserverpb.RangeResponse, error)
}

// EtcdAdmissionReader reads a persistent admission via the native etcd KV
// service. Each call asks the current quorum for a new linearizable read.
type EtcdAdmissionReader struct{ *etcdExactReader }

type etcdExactReader struct {
	installationID string
	key            string
	clusterID      uint64
	timeout        time.Duration
	members        []etcdMember
	clientChain    []*x509.Certificate
	now            func() time.Time
	preferred      atomic.Uint32

	mu       sync.Mutex
	latest   etcdRecordRevision
	disputed bool
}

type etcdRecordRevision struct {
	created int64
	mod     int64
	version int64
	digest  [sha256.Size]byte
}

var _ AdmissionReader = (*EtcdAdmissionReader)(nil)

// NewEtcdAdmissionReader configures the pinned connections without making a
// read. The returned reader owns those connections.
func NewEtcdAdmissionReader(config EtcdConfig) (*EtcdAdmissionReader, error) {
	reader, err := newEtcdExactReader(config)
	if err != nil {
		return nil, err
	}
	return &EtcdAdmissionReader{reader}, nil
}

func newEtcdExactReader(config EtcdConfig) (*etcdExactReader, error) {
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	clusterID := etcdID(config.ClusterID)
	if !wireID.MatchString(config.InstallationID) || !validEtcdKey(config.Key) || clusterID == 0 ||
		len(config.Endpoints) == 0 || config.Timeout < 0 || config.Timeout > maxTimeout ||
		config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) {
		return nil, errInvalidConfig
	}
	certificate, chain, err := etcdClientCertificate(config.ClientCertificate)
	if err != nil {
		return nil, err
	}
	reader := &etcdExactReader{
		installationID: config.InstallationID, key: config.Key, clusterID: clusterID, timeout: config.Timeout,
		clientChain: chain, now: time.Now,
	}
	addresses := make(map[string]bool, len(config.Endpoints))
	members := make(map[uint64]bool, len(config.Endpoints))
	certificates := make(map[[sha256.Size]byte]bool, len(config.Endpoints))
	roots := config.RootCAs.Clone()
	for _, endpoint := range config.Endpoints {
		host, valid := etcdEndpointHost(endpoint.Address)
		id, fingerprint := etcdID(endpoint.MemberID), endpoint.CertificateSHA256
		if !valid || id == 0 || fingerprint == ([sha256.Size]byte{}) ||
			addresses[endpoint.Address] || members[id] || certificates[fingerprint] {
			_ = reader.Close()
			return nil, errInvalidConfig
		}
		addresses[endpoint.Address], members[id], certificates[fingerprint] = true, true, true
		conn, err := grpc.NewClient("passthrough:///"+endpoint.Address,
			grpc.WithTransportCredentials(newEtcdCredentials(host, roots, certificate, fingerprint)),
			grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
			grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxEtcdRecordBytes+maxEtcdKeyBytes+512)),
		)
		if err != nil {
			_ = reader.Close()
			return nil, errInvalidConfig
		}
		reader.members = append(reader.members, etcdMember{id: id, conn: conn, read: etcdserverpb.NewKVClient(conn).Range})
	}
	return reader, nil
}

// Close releases the member connections.
func (r *etcdExactReader) Close() error {
	if r == nil {
		return nil
	}
	var err error
	for _, member := range r.members {
		err = errors.Join(err, member.conn.Close())
	}
	return err
}

type etcdCredentials struct {
	credentials.TransportCredentials
	config      *tls.Config
	certificate tls.Certificate
}

func newEtcdCredentials(host string, roots *x509.CertPool, certificate tls.Certificate, fingerprint [sha256.Size]byte) *etcdCredentials {
	config := &tls.Config{
		ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				sha256.Sum256(state.PeerCertificates[0].Raw) != fingerprint {
				return errUnavailable
			}
			return nil
		},
	}
	return &etcdCredentials{TransportCredentials: credentials.NewTLS(config), config: config, certificate: certificate}
}

func (c *etcdCredentials) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	config := c.config.Clone()
	selected := false
	config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if err := request.SupportsCertificate(&c.certificate); err != nil {
			return nil, errUnavailable
		}
		selected = true
		return &c.certificate, nil
	}
	conn, info, err := credentials.NewTLS(config).ClientHandshake(ctx, authority, raw)
	if err != nil {
		return nil, nil, err
	}
	if !selected {
		_ = conn.Close()
		return nil, nil, errUnavailable
	}
	return conn, info, nil
}

func (c *etcdCredentials) Clone() credentials.TransportCredentials {
	return &etcdCredentials{TransportCredentials: c.TransportCredentials.Clone(), config: c.config.Clone(), certificate: c.certificate}
}

func (c *etcdCredentials) OverrideServerName(serverName string) error {
	if serverName != c.config.ServerName {
		return errInvalidConfig
	}
	return nil
}

func etcdClientCertificate(certificate tls.Certificate) (tls.Certificate, []*x509.Certificate, error) {
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return tls.Certificate{}, nil, errInvalidConfig
	}
	certificate.Certificate = slices.Clone(certificate.Certificate)
	chain := make([]*x509.Certificate, len(certificate.Certificate))
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
		cert, err := x509.ParseCertificate(certificate.Certificate[i])
		if err != nil {
			return tls.Certificate{}, nil, errInvalidConfig
		}
		chain[i] = cert
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	certificate.Leaf = chain[0]
	if certificate.Leaf.IsCA || certificate.Leaf.Subject.CommonName == "" {
		return tls.Certificate{}, nil, errInvalidConfig
	}
	return certificate, chain, nil
}

func etcdID(raw string) uint64 {
	id, err := strconv.ParseUint(raw, 16, 64)
	if err != nil || strconv.FormatUint(id, 16) != raw {
		return 0
	}
	return id
}

func validEtcdKey(key string) bool {
	if len(key) > maxEtcdKeyBytes || !strings.HasPrefix(key, "/") || path.Clean(key) != key {
		return false
	}
	for segment := range strings.SplitSeq(key[1:], "/") {
		if !wireID.MatchString(segment) {
			return false
		}
	}
	return true
}

func etcdEndpointHost(address string) (string, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", false
	}
	origin := "https://" + address
	canonical, err := ioriclient.NormalizeOrigin(origin)
	if port == "443" {
		origin = strings.TrimSuffix(origin, ":443")
	}
	return host, err == nil && origin == canonical
}

func (r *EtcdAdmissionReader) CurrentAdmission(ctx context.Context, installationID string) (Admission, error) {
	if r == nil {
		return Admission{}, errUnavailable
	}
	var admission Admission
	err := r.readRecord(ctx, installationID, func(value []byte, revision int64) bool {
		var valid bool
		admission, valid = DecodeAdmissionRecord(value, installationID)
		admission.Revision = uint64(revision)
		return valid
	})
	if err != nil {
		return Admission{}, err
	}
	return admission, nil
}

// readRecord only advances the high-water mark after the calling admission
// decoder has accepted the persistent record's own typed schema.
func (r *etcdExactReader) readRecord(ctx context.Context, installationID string, decode func([]byte, int64) bool) error {
	if r == nil || len(r.members) == 0 || installationID != r.installationID {
		return errUnavailable
	}
	// Certificate authentication is scoped to this reader's credential.
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), r.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	start := int(r.preferred.Load())
	for offset := range r.members {
		if verificationExpired(ctx) || !ownerhttp.CertificateChainValidAt(r.clientChain, r.now()) {
			break
		}
		index := (start + offset) % len(r.members)
		member := r.members[index]
		budget := time.Until(deadline) / time.Duration(len(r.members)-offset)
		attempt, stop := context.WithTimeout(ctx, budget)
		// An exact key with no serializable flag or historical revision reads
		// the current value after reaching consensus.
		var remote peer.Peer
		response, err := member.read(attempt, &etcdserverpb.RangeRequest{Key: []byte(r.key), Limit: 1}, grpc.Peer(&remote))
		expired := verificationExpired(attempt)
		stop()
		if err != nil || expired {
			switch status.Code(err) {
			case codes.OK, codes.Unavailable, codes.DeadlineExceeded:
				continue
			default:
				return errUnavailable
			}
		}
		now := r.now()
		if !ownerhttp.CertificateChainValidAt(r.clientChain, now) {
			return errUnavailable
		}
		tlsInfo, ok := remote.AuthInfo.(credentials.TLSInfo)
		if !ok || !ownerhttp.PeerValidAt(tlsInfo.State, now) {
			continue
		}
		value, revision, valid := r.decodeResponse(member.id, response)
		if !valid || !decode(value, revision.mod) || !r.observeRevision(ctx, revision) {
			return errInvalidResponse
		}
		r.preferred.Store(uint32(index))
		return nil
	}
	return errUnavailable
}

func (r *etcdExactReader) decodeResponse(memberID uint64, response *etcdserverpb.RangeResponse) ([]byte, etcdRecordRevision, bool) {
	if response == nil || response.Header == nil || response.Header.ClusterId != r.clusterID ||
		response.Header.MemberId != memberID || response.Header.RaftTerm == 0 ||
		response.Count != 1 || response.More || len(response.Kvs) != 1 {
		return nil, etcdRecordRevision{}, false
	}
	record := response.Kvs[0]
	if record == nil || string(record.Key) != r.key || record.Lease != 0 || record.Version <= 0 ||
		record.CreateRevision <= 0 || record.ModRevision < record.CreateRevision || response.Header.Revision < record.ModRevision {
		return nil, etcdRecordRevision{}, false
	}
	return record.Value, etcdRecordRevision{
		created: record.CreateRevision, mod: record.ModRevision, version: record.Version, digest: sha256.Sum256(record.Value),
	}, true
}

func (r *etcdExactReader) observeRevision(ctx context.Context, revision etcdRecordRevision) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if verificationExpired(ctx) || revision.mod < r.latest.mod {
		return false
	}
	if revision.mod == r.latest.mod {
		r.disputed = r.disputed || revision != r.latest
		return !r.disputed
	}
	// Replacing the key would discard the record's closed and active history.
	if r.latest.mod != 0 && (revision.created != r.latest.created || revision.version <= r.latest.version) {
		return false
	}
	r.latest, r.disputed = revision, false
	return true
}

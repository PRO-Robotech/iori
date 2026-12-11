// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kanameauthority reads native Kaname registrations over mutual TLS.
// It also provides the laboratory Vault exchange on a separate connection.
package kanameauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	callTimeout = 3 * time.Second
	maxRequest  = 64 << 10
	maxReply    = 16 << 10
)

var (
	errPeer       = errors.New("invalid Kaname authority peer configuration")
	errIdentities = errors.New("Kaname authority calls require distinct client identities")
	errTLS        = errors.New("Kaname authority peer authentication failed")
	errLogging    = errors.New("Kaname authority requires gRPC payload logging disabled")
	hostname      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)
)

// Peer identifies a host:port endpoint, its exact server SPIFFE URI and one
// static client key pair with explicit server CA roots.
type Peer struct {
	Address string
	TLS     *tls.Config
	PeerURI string
}

// RegistrationClient owns the connection for CheckRegistration.
type RegistrationClient struct {
	contract registrationContract
	conn     *grpc.ClientConn
}

// Clients owns the registration and laboratory Vault exchange connections.
type Clients struct {
	registration   *RegistrationClient
	exchange       *grpc.ClientConn
	exchangeMethod protoreflect.MethodDescriptor
}

var (
	_ kanameregistry.Reader         = (*RegistrationClient)(nil)
	_ kanameregistry.Reader         = (*Clients)(nil)
	_ access.VaultExchangeTransport = (*Clients)(nil)
)

// OpenRegistration validates the installed CheckRegistration descriptor and its
// mTLS profile. The connection is established on the first call.
func OpenRegistration(descriptor []byte, registration Peer) (*RegistrationClient, error) {
	if os.Getenv("GRPC_BINARY_LOG_FILTER") != "" || grpc.EnableTracing {
		return nil, errLogging
	}
	files, err := loadDescriptorFiles(descriptor)
	if err != nil {
		return nil, err
	}
	contract, err := bindRegistration(files)
	if err != nil {
		return nil, err
	}
	registrationTLS, expiry, err := pinnedTLS(registration)
	if err != nil {
		return nil, err
	}
	return newRegistrationClient(registration.Address, newMutualTLS(registrationTLS, expiry), contract)
}

func newRegistrationClient(address string, transport mutualTLS, contract registrationContract) (*RegistrationClient, error) {
	conn, err := ownerConn(address, transport)
	if err != nil {
		return nil, errPeer
	}
	return &RegistrationClient{contract: contract, conn: conn}, nil
}

// Close releases the registration connection.
func (c *RegistrationClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Open validates the installed descriptor and both laboratory mTLS profiles.
// Connections are established on the first call.
func Open(descriptor []byte, registration, exchange Peer, issuerMethod string) (*Clients, error) {
	if os.Getenv("GRPC_BINARY_LOG_FILTER") != "" || grpc.EnableTracing {
		return nil, errLogging
	}
	files, err := loadDescriptorFiles(descriptor)
	if err != nil {
		return nil, err
	}
	contract, err := bindRegistration(files)
	if err != nil {
		return nil, err
	}
	exchangeMethod, err := bindExchange(files, issuerMethod)
	if err != nil {
		return nil, err
	}
	registrationTLS, registrationExpiry, err := pinnedTLS(registration)
	if err != nil {
		return nil, err
	}
	exchangeTLS, exchangeExpiry, err := pinnedTLS(exchange)
	if err != nil {
		return nil, err
	}
	reader, issuer := registrationTLS.Certificates[0].Leaf, exchangeTLS.Certificates[0].Leaf
	if reader.URIs[0].String() == issuer.URIs[0].String() || bytes.Equal(reader.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) {
		return nil, errIdentities
	}
	registrationClient, err := newRegistrationClient(registration.Address, newMutualTLS(registrationTLS, registrationExpiry), contract)
	if err != nil {
		return nil, err
	}
	exchangeConn, err := ownerConn(exchange.Address, newMutualTLS(exchangeTLS, exchangeExpiry))
	if err != nil {
		_ = registrationClient.Close()
		return nil, errPeer
	}
	return &Clients{registration: registrationClient, exchange: exchangeConn, exchangeMethod: exchangeMethod}, nil
}

func (c *Clients) Close() error {
	return errors.Join(c.registration.Close(), c.exchange.Close())
}

func pinnedTLS(peer Peer) (*tls.Config, time.Time, error) {
	host, port, addressErr := net.SplitHostPort(peer.Address)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if addressErr != nil || portErr != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != port ||
		(!hostname.MatchString(host) && net.ParseIP(host) == nil) || !ownerhttp.ValidPeerURI(peer.PeerURI) {
		return nil, time.Time{}, errPeer
	}
	source := peer.TLS
	if source == nil || source.InsecureSkipVerify || source.RootCAs == nil || source.RootCAs.Equal(x509.NewCertPool()) ||
		len(source.Certificates) != 1 || source.GetClientCertificate != nil || source.ServerName != "" && source.ServerName != host ||
		source.Time != nil || source.KeyLogWriter != nil || source.ClientSessionCache != nil || source.VerifyConnection != nil ||
		source.VerifyPeerCertificate != nil || source.EncryptedClientHelloRejectionVerify != nil {
		return nil, time.Time{}, errPeer
	}
	minimumTLS := max(source.MinVersion, tls.VersionTLS12)
	if minimumTLS > tls.VersionTLS13 || source.MaxVersion != 0 && source.MaxVersion < minimumTLS {
		return nil, time.Time{}, errPeer
	}
	certificate, expiry, err := clientKeyPair(source.Certificates[0], peer.PeerURI)
	if err != nil {
		return nil, time.Time{}, err
	}
	config := source.Clone()
	config.Certificates = []tls.Certificate{certificate}
	config.RootCAs = source.RootCAs.Clone()
	config.ServerName = host
	config.MinVersion = minimumTLS
	config.NextProtos = []string{"h2"}
	config.Renegotiation = tls.RenegotiateNever
	config.SessionTicketsDisabled = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], peer.PeerURI) {
			return errTLS
		}
		return nil
	}
	return config, expiry, nil
}

func clientKeyPair(certificate tls.Certificate, peerURI string) (tls.Certificate, time.Time, error) {
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok || len(certificate.Certificate) == 0 {
		return tls.Certificate{}, time.Time{}, errPeer
	}
	certificate.Certificate = slices.Clone(certificate.Certificate)
	chain := make([]*x509.Certificate, len(certificate.Certificate))
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
		parsed, err := x509.ParseCertificate(certificate.Certificate[i])
		if err != nil {
			return tls.Certificate{}, time.Time{}, errPeer
		}
		chain[i] = parsed
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	certificate.OCSPStaple = bytes.Clone(certificate.OCSPStaple)
	certificate.SignedCertificateTimestamps = slices.Clone(certificate.SignedCertificateTimestamps)
	for i, sct := range certificate.SignedCertificateTimestamps {
		certificate.SignedCertificateTimestamps[i] = bytes.Clone(sct)
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() == peerURI ||
		!ownerhttp.ValidPeerURI(leaf.URIs[0].String()) || !ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) ||
		!ownerhttp.CertificateChainValidAt(chain, time.Now()) {
		return tls.Certificate{}, time.Time{}, errPeer
	}
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(key, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, time.Time{}, errPeer
	}
	certificate.Leaf = leaf
	return certificate, chainExpiry(chain), nil
}

func ownerConn(address string, transport mutualTLS) (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///"+address,
		grpc.WithTransportCredentials(transport), grpc.WithNoProxy(),
		grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxRequest), grpc.MaxCallRecvMsgSize(maxReply)),
	)
}

func invokeOwner(ctx context.Context, connection *grpc.ClientConn, method protoreflect.MethodDescriptor, request *dynamicpb.Message) (*dynamicpb.Message, codes.Code) {
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), callTimeout)
	defer cancel()
	reply := dynamicpb.NewMessage(method.Output())
	path := "/" + string(method.Parent().FullName()) + "/" + string(method.Name())
	err := connection.Invoke(ctx, path, request, reply)
	if ctx.Err() != nil {
		return nil, codes.Unavailable
	}
	if err != nil {
		return nil, status.Code(err)
	}
	return reply, codes.OK
}

func field(message protoreflect.Message, name protoreflect.Name) protoreflect.FieldDescriptor {
	return message.Descriptor().Fields().ByName(name)
}

func get(message protoreflect.Message, name protoreflect.Name) protoreflect.Value {
	return message.Get(field(message, name))
}

func set(message protoreflect.Message, name protoreflect.Name, value protoreflect.Value) {
	message.Set(field(message, name), value)
}

func readTimestamp(message protoreflect.Message, name protoreflect.Name) (time.Time, bool) {
	if !message.Has(field(message, name)) {
		return time.Time{}, false
	}
	timestamp := get(message, name).Message()
	if len(timestamp.GetUnknown()) != 0 {
		return time.Time{}, false
	}
	value := timestamppb.Timestamp{
		Seconds: get(timestamp, "seconds").Int(), Nanos: int32(get(timestamp, "nanos").Int()),
	}
	if value.CheckValid() != nil || value.AsTime().IsZero() {
		return time.Time{}, false
	}
	return value.AsTime(), true
}

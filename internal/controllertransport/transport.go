// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package controllertransport opens private Iori gRPC connections with an
// explicit controller RPC boundary.
package controllertransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxTimeout = 30 * time.Second
	maxMessage = 4 << 20
)

var (
	errConfig = errors.New("invalid private controller transport configuration")
	errTLS    = errors.New("private controller mTLS authentication failed")
	principal = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// RedactStatus replaces a peer error message while retaining its typed gRPC
// details, including the server's retry and authorization signals.
func RedactStatus(err error, message string) error {
	failure := status.Convert(err).Proto()
	failure.Message = message
	return status.FromProto(failure).Err()
}

// Access limits the RPCs a connection may authenticate.
type Access uint8

const (
	ReadTarget Access = iota + 1
	WriteReports
	ReadAssignedTargets
)

func (a Access) permits(method string) bool {
	switch a {
	case ReadTarget:
		return method == ioriv1.InternalControllerService_GetTarget_FullMethodName
	case ReadAssignedTargets:
		return method == ioriv1.InternalControllerService_GetTarget_FullMethodName ||
			method == ioriv1.InternalControllerService_ListTargets_FullMethodName ||
			method == ioriv1.InternalControllerService_ListAssignedProjects_FullMethodName
	case WriteReports:
		return method == ioriv1.InternalControllerService_ReportAssignmentBarrier_FullMethodName ||
			method == ioriv1.InternalControllerService_ReportStatus_FullMethodName
	default:
		return false
	}
}

// Config binds one controller to one private Iori gRPC origin and peer.
type Config struct {
	Origin            string
	PeerURI           string
	ControllerID      string
	AccountID         string
	PrivateAudience   string
	RootCAs           *x509.CertPool
	ClientCertificate tls.Certificate
	// Credential reads the current short-lived original Kaname bearer for the
	// same controller and the Iori private audience. It must honor cancellation.
	Credential func(context.Context) (string, error)
	Timeout    time.Duration
}

// Open configures a connection to the exact private listener. Dialing begins
// when the caller invokes an RPC.
func Open(cfg Config, access Access) (*grpc.ClientConn, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || !ownerhttp.ValidPeerURI(cfg.PeerURI) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		!principal.MatchString(cfg.ControllerID) || !principal.MatchString(cfg.AccountID) || !validPrivateAudience(cfg.PrivateAudience) ||
		cfg.Credential == nil || cfg.Timeout <= 0 || cfg.Timeout > maxTimeout ||
		(access != ReadTarget && access != ReadAssignedTargets && access != WriteReports) {
		return nil, errConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, errConfig
	}
	port := endpoint.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(endpoint.Hostname(), port)
	certificate, err := copyControllerCertificate(cfg.ClientCertificate)
	if err != nil {
		return nil, err
	}
	peerURI := cfg.PeerURI
	tlsConfig := &tls.Config{
		RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS12,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], peerURI) {
				return errTLS
			}
			return nil
		},
	}
	transport := &controllerTLS{
		TransportCredentials: credentials.NewTLS(tlsConfig), config: tlsConfig, client: certificate, address: address,
	}
	credential := controllerCredential{
		read: cfg.Credential, leaf: certificate.Leaf,
		controllerID: cfg.ControllerID, accountID: cfg.AccountID, audience: cfg.PrivateAudience, access: access,
	}
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithAuthority(address),
		grpc.WithTransportCredentials(transport), grpc.WithPerRPCCredentials(credential),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)),
	)
	if err != nil {
		return nil, errConfig
	}
	return conn, nil
}

func validPrivateAudience(audience string) bool {
	if audience == "" || len(audience) > 2048 || !utf8.ValidString(audience) {
		return false
	}
	for _, character := range audience {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

func copyControllerCertificate(certificate tls.Certificate) (tls.Certificate, error) {
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return tls.Certificate{}, errConfig
	}
	certificate.Certificate = slices.Clone(certificate.Certificate)
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return tls.Certificate{}, errConfig
	}
	certificate.Leaf = leaf
	return certificate, nil
}

type controllerTLS struct {
	credentials.TransportCredentials
	config  *tls.Config
	client  tls.Certificate
	address string
}

func (c *controllerTLS) ClientHandshake(ctx context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	config := c.config.Clone()
	requested := false
	config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if err := request.SupportsCertificate(&c.client); err != nil {
			return nil, errTLS
		}
		requested = true
		return &c.client, nil
	}
	conn, auth, err := credentials.NewTLS(config).ClientHandshake(ctx, c.address, raw)
	if err != nil {
		return nil, nil, errTLS
	}
	if !requested {
		_ = conn.Close()
		return nil, nil, errTLS
	}
	return conn, auth, nil
}

func (c *controllerTLS) Clone() credentials.TransportCredentials {
	return &controllerTLS{TransportCredentials: c.TransportCredentials.Clone(), config: c.config.Clone(), client: c.client, address: c.address}
}

type controllerCredential struct {
	read         func(context.Context) (string, error)
	leaf         *x509.Certificate
	controllerID string
	accountID    string
	audience     string
	access       Access
}

func (c controllerCredential) RequireTransportSecurity() bool { return true }

// NewCredentialCandidateReader checks outgoing controller credentials against
// the installed principal, account and private audience. The remote private API
// still authenticates the unchanged bearer and its mTLS peer.
func NewCredentialCandidateReader(controllerID, accountID, audience string, source func(context.Context) (string, error)) (func(context.Context) (string, error), error) {
	if !principal.MatchString(controllerID) || !principal.MatchString(accountID) || !validPrivateAudience(audience) || source == nil {
		return nil, errConfig
	}
	credential := controllerCredential{read: source, controllerID: controllerID, accountID: accountID, audience: audience}
	return credential.readCandidate, nil
}

func (c controllerCredential) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	request, ok := credentials.RequestInfoFromContext(ctx)
	tlsInfo, isTLS := request.AuthInfo.(credentials.TLSInfo)
	if !ok || !isTLS || tlsInfo.State.NegotiatedProtocol != "h2" ||
		!c.access.permits(request.Method) || !c.validTLS(tlsInfo.State) {
		return nil, status.Error(codes.Unauthenticated, "private controller mTLS authentication failed")
	}
	token, err := c.readCandidate(ctx)
	if err != nil {
		return nil, err
	}
	if !c.validTLS(tlsInfo.State) {
		return nil, status.Error(codes.Unauthenticated, "private controller credential rejected")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

func (c controllerCredential) readCandidate(ctx context.Context) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", status.Error(codes.Unavailable, "private controller credential unavailable")
	}
	credentialCtx := metadata.NewOutgoingContext(metadata.NewIncomingContext(ctx, nil), nil)
	token, err := c.read(credentialCtx)
	if err != nil || ctx.Err() != nil {
		return "", status.Error(codes.Unavailable, "private controller credential unavailable")
	}
	if !c.matchesCandidate(token) {
		return "", status.Error(codes.Unauthenticated, "private controller credential rejected")
	}
	return token, nil
}

func (c controllerCredential) validTLS(state tls.ConnectionState) bool {
	now := time.Now()
	return !now.Before(c.leaf.NotBefore) && now.Before(c.leaf.NotAfter) && ownerhttp.PeerValidAt(state, now)
}

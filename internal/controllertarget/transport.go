// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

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
	maxTargetTimeout = 30 * time.Second
	maxTargetReply   = 4 << 20
)

var (
	errTargetConfig   = errors.New("invalid private GetTarget transport configuration")
	errTargetTLS      = errors.New("private GetTarget mTLS authentication failed")
	targetEnvironment = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	targetPrincipal   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// Config binds the trusted executor to one private Iori gRPC origin and peer.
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

// Client reads the current target as the installed controller identity.
type Client struct {
	conn         *grpc.ClientConn
	targets      ioriv1.InternalControllerServiceClient
	controllerID string
	accountID    string
	timeout      time.Duration
}

// Open configures a connection to the exact private listener. Dialing begins
// when the first GetTarget call is made.
func Open(cfg Config) (*Client, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || !ownerhttp.ValidPeerURI(cfg.PeerURI) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		!targetPrincipal.MatchString(cfg.ControllerID) || !targetPrincipal.MatchString(cfg.AccountID) || !validPrivateAudience(cfg.PrivateAudience) ||
		cfg.Credential == nil || cfg.Timeout <= 0 || cfg.Timeout > maxTargetTimeout {
		return nil, errTargetConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, errTargetConfig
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
				return errTargetTLS
			}
			return nil
		},
	}
	transport := &controllerTLS{
		TransportCredentials: credentials.NewTLS(tlsConfig), config: tlsConfig, client: certificate, address: address,
	}
	credential := controllerCredential{
		read: cfg.Credential, leaf: certificate.Leaf,
		controllerID: cfg.ControllerID, accountID: cfg.AccountID, audience: cfg.PrivateAudience,
	}
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithAuthority(address),
		grpc.WithTransportCredentials(transport), grpc.WithPerRPCCredentials(credential),
		grpc.WithNoProxy(), grpc.WithDisableServiceConfig(), grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxTargetReply)),
	)
	if err != nil {
		return nil, errTargetConfig
	}
	return &Client{
		conn: conn, targets: ioriv1.NewInternalControllerServiceClient(conn),
		controllerID: cfg.ControllerID, accountID: cfg.AccountID, timeout: cfg.Timeout,
	}, nil
}

// BoundController returns the installation's controller service account and Account IDs.
func (c *Client) BoundController() (controllerID, accountID string) {
	if c == nil {
		return "", ""
	}
	return c.controllerID, c.accountID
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

// GetTarget reads one Environment through the authenticated private RPC.
func (c *Client) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if !targetEnvironment.MatchString(environmentID) {
		return nil, status.Error(codes.InvalidArgument, "invalid Environment ID")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// An executor request may carry its own unrelated credentials and headers.
	// The private Iori call receives only its dedicated transport credential.
	ctx = metadata.NewIncomingContext(ctx, nil)
	ctx = metadata.NewOutgoingContext(ctx, nil)
	target, err := c.targets.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environmentID})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, status.Error(status.Code(err), "private GetTarget failed")
	}
	if target.GetTarget().GetAddress().GetEnvironmentId() != environmentID {
		return nil, status.Error(codes.DataLoss, "private GetTarget returned a different Environment")
	}
	return target, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error { return c.conn.Close() }

func copyControllerCertificate(certificate tls.Certificate) (tls.Certificate, error) {
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return tls.Certificate{}, errTargetConfig
	}
	certificate.Certificate = slices.Clone(certificate.Certificate)
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return tls.Certificate{}, errTargetConfig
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
			return nil, errTargetTLS
		}
		requested = true
		return &c.client, nil
	}
	conn, auth, err := credentials.NewTLS(config).ClientHandshake(ctx, c.address, raw)
	if err != nil {
		return nil, nil, errTargetTLS
	}
	if !requested {
		_ = conn.Close()
		return nil, nil, errTargetTLS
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
}

func (c controllerCredential) RequireTransportSecurity() bool { return true }

func (c controllerCredential) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	request, ok := credentials.RequestInfoFromContext(ctx)
	tlsInfo, isTLS := request.AuthInfo.(credentials.TLSInfo)
	if !ok || !isTLS || tlsInfo.State.NegotiatedProtocol != "h2" ||
		request.Method != ioriv1.InternalControllerService_GetTarget_FullMethodName || !c.validTLS(tlsInfo.State) {
		return nil, status.Error(codes.Unauthenticated, "private GetTarget mTLS authentication failed")
	}
	token, err := c.read(ctx)
	if err != nil || ctx.Err() != nil {
		return nil, status.Error(codes.Unavailable, "private GetTarget credential unavailable")
	}
	if !c.matchesCandidate(token) || !c.validTLS(tlsInfo.State) {
		return nil, status.Error(codes.Unauthenticated, "private GetTarget credential rejected")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

func (c controllerCredential) validTLS(state tls.ConnectionState) bool {
	now := time.Now()
	return !now.Before(c.leaf.NotBefore) && now.Before(c.leaf.NotAfter) && ownerhttp.PeerValidAt(state, now)
}

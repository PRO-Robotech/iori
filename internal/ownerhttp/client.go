// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ownerhttp sends bounded JSON requests to a pinned mTLS endpoint.
package ownerhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const maxOwnerConnections = 8

var (
	ErrInvalidConfig   = errors.New("invalid owner transport configuration")
	ErrInvalidRequest  = errors.New("invalid owner transport request")
	ErrInvalidResponse = errors.New("invalid owner transport response")
	ErrUnavailable     = errors.New("owner transport unavailable")

	peerPattern       = regexp.MustCompile(`^spiffe://[a-z0-9._-]{1,255}((/[A-Za-z0-9._-]+)+)$`)
	endpointPath      = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+(:[A-Za-z][A-Za-z0-9]*)?$`)
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// Config binds one installed owner endpoint, peer identity and client credential.
type Config struct {
	Origin            string
	Path              string
	PeerURI           string
	ClientCertificate tls.Certificate
	RootCAs           *x509.CertPool
	Timeout           time.Duration
	RequestLimit      int
	ResponseLimit     int
	ConnectionLimit   int    // Zero uses the default of eight connections.
	MinTLSVersion     uint16 // Zero uses TLS 1.2.
}

type Client struct {
	endpoint      string
	http          *http.Client
	requestLimit  int
	responseLimit int
}

func New(config Config) (*Client, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	certificate := config.ClientCertificate
	if err != nil || !endpointPath.MatchString(config.Path) || path.Clean(config.Path) != config.Path ||
		!ValidPeerURI(config.PeerURI) || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		len(certificate.Certificate) == 0 || certificate.PrivateKey == nil || config.Timeout <= 0 ||
		config.RequestLimit <= 0 || config.ResponseLimit <= 0 || int64(config.ResponseLimit) == math.MaxInt64 ||
		config.ConnectionLimit < 0 || config.ConnectionLimit > maxOwnerConnections {
		return nil, ErrInvalidConfig
	}
	if config.ConnectionLimit == 0 {
		config.ConnectionLimit = maxOwnerConnections
	}
	if config.MinTLSVersion == 0 {
		config.MinTLSVersion = tls.VersionTLS12
	}
	if config.MinTLSVersion != tls.VersionTLS12 && config.MinTLSVersion != tls.VersionTLS13 {
		return nil, ErrInvalidConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	endpoint.Path = config.Path

	certificate.Certificate = slices.Clone(certificate.Certificate)
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || certificate.Leaf.IsCA {
		return nil, ErrInvalidConfig
	}

	tlsConfig := &tls.Config{
		ServerName: endpoint.Hostname(), RootCAs: config.RootCAs.Clone(),
		MinVersion: config.MinTLSVersion, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!MatchesPeerURI(state.PeerCertificates[0], config.PeerURI) {
				return ErrUnavailable
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: config.Timeout}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				handshake := tlsConfig.Clone()
				requestedClientCertificate := false
				handshake.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if err := request.SupportsCertificate(&certificate); err != nil {
						return nil, ErrUnavailable
					}
					requestedClientCertificate = true
					return &certificate, nil
				}
				dial := tls.Dialer{NetDialer: dialer, Config: handshake}
				conn, err := dial.DialContext(ctx, network, address)
				if err != nil {
					return nil, ErrUnavailable
				}
				if !requestedClientCertificate {
					conn.Close()
					return nil, ErrUnavailable
				}
				return conn, nil
			},
			Protocols:              protocols,
			DisableKeepAlives:      true, // Each request has a fresh mTLS handshake.
			DisableCompression:     true,
			MaxConnsPerHost:        config.ConnectionLimit,
			MaxResponseHeaderBytes: 32 << 10,
		},
		Timeout:       config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{
		endpoint: endpoint.String(), http: client,
		requestLimit: config.RequestLimit, responseLimit: config.ResponseLimit,
	}, nil
}

// ValidPeerURI reports whether raw is a canonical owner SPIFFE URI.
func ValidPeerURI(raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	match := peerPattern.FindStringSubmatch(raw)
	return len(match) != 0 && path.Clean(match[1]) == match[1]
}

// MatchesPeerURI checks an already verified peer leaf for the single exact URI SAN.
func MatchesPeerURI(cert *x509.Certificate, want string) bool {
	if cert == nil || cert.IsCA || cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || len(cert.URIs) != 1 {
		return false
	}
	// Compare the encoded SAN to preserve URI spelling, including empty fragments.
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(subjectAltNameOID) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &names)
		if err != nil || len(rest) != 0 {
			return false
		}
		for _, name := range names {
			if name.Class == asn1.ClassContextSpecific && name.Tag == 6 && !name.IsCompound {
				return string(name.Bytes) == want
			}
		}
	}
	return false
}

// Post sends one request to the configured endpoint. The caller validates the
// authority-specific response schema and meaning.
func (c *Client) Post(ctx context.Context, payload []byte) ([]byte, error) {
	raw, _, err := c.post(ctx, payload, "", "")
	return raw, err
}

// PostMutation sends the original bearer and idempotency key in one exchange
// with the pinned mTLS endpoint. It also returns a bounded JSON error response
// and its status so the caller can validate the application error contract.
func (c *Client) PostMutation(ctx context.Context, payload []byte, bearer, key string) ([]byte, int, error) {
	if !ioriclient.ValidMutationCredentials(bearer, key) {
		return nil, 0, ErrInvalidRequest
	}
	return c.post(ctx, payload, bearer, key)
}

// PostNoContent sends a JSON request and requires an unframed HTTP 204.
func (c *Client) PostNoContent(ctx context.Context, payload []byte) error {
	resp, err := c.send(ctx, payload, "", "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if ctx.Err() != nil || resp.StatusCode != http.StatusNoContent {
		return ErrUnavailable
	}
	// net/http reports zero body length for a 204 even when the peer sent a
	// Content-Length header. Check the headers and normalized transfer coding.
	if resp.ContentLength != 0 || len(resp.TransferEncoding) != 0 || len(resp.Trailer) != 0 ||
		len(resp.Header.Values("Content-Length")) != 0 || len(resp.Header.Values("Content-Encoding")) != 0 ||
		len(resp.Header.Values("Trailer")) != 0 {
		return ErrInvalidResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1))
	if err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if len(raw) != 0 {
		return ErrInvalidResponse
	}
	return nil
}

func (c *Client) post(ctx context.Context, payload []byte, bearer, key string) ([]byte, int, error) {
	resp, err := c.send(ctx, payload, bearer, key)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if ctx.Err() != nil || (status != http.StatusOK && (bearer == "" || status < 400 || status >= 600)) {
		return nil, 0, ErrUnavailable
	}
	if len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 ||
		resp.ContentLength > int64(c.responseLimit) {
		return nil, 0, ErrInvalidResponse
	}
	mediaType, parameters, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if charset, present := parameters["charset"]; err != nil || mediaType != "application/json" ||
		(present && !strings.EqualFold(charset, "utf-8")) {
		return nil, 0, ErrInvalidResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.responseLimit)+1))
	if err != nil || ctx.Err() != nil {
		return nil, 0, ErrUnavailable
	}
	if len(raw) > c.responseLimit || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, 0, ErrInvalidResponse
	}
	return raw, status, nil
}

func (c *Client) send(ctx context.Context, payload []byte, bearer, key string) (*http.Response, error) {
	if c == nil || c.http == nil {
		return nil, ErrUnavailable
	}
	if len(payload) > c.requestLimit || !utf8.Valid(payload) || !json.Valid(payload) {
		return nil, ErrInvalidRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Idempotency-Key", key)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	return resp, nil
}

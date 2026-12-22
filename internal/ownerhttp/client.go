// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ownerhttp sends bounded JSON requests to an explicitly authenticated TLS endpoint.
package ownerhttp

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	"sync"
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
	readBearer        = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// Config binds one installed owner endpoint, peer identity and client credential.
// Federation carries a rotating Kaname credential only to its exact server and
// audience. It is mutually exclusive with client certificates and forwarded tokens.
type Federation struct {
	Audience   string
	ServerURI  string
	Credential func(context.Context) (string, error)
	Permits    func(path string) bool
}

type Config struct {
	Federation        *Federation
	Origin            string
	Path              string
	PeerURI           string
	PeerSPKISHA256    [sha256.Size]byte // Zero uses CA, DNS and URI verification alone.
	ClientCertificate tls.Certificate
	// ReadClientCertificate refreshes an installed client credential without
	// changing the exact URI or SPKI in ClientCertificate.
	ReadClientCertificate func(context.Context) (tls.Certificate, error)
	RootCAs               *x509.CertPool
	Timeout               time.Duration
	RequestLimit          int
	ResponseLimit         int
	ConnectionLimit       int    // Zero uses the default of eight connections.
	MinTLSVersion         uint16 // Zero uses TLS 1.2.
	RequireHTTP2          bool   // Требует h2 по TLS. Без флага используется HTTP/1.1.
	// CancelDialWithRequest releases an in-progress fresh connection when its request ends.
	CancelDialWithRequest bool
}

type Client struct {
	federated             func(context.Context) (string, error)
	endpoint              string
	http                  *http.Client
	requestLimit          int
	responseLimit         int
	cancelDialWithRequest bool
}

type ownerDialRequestKey struct{}

// Propagate cancellation through net/http's detached dial context. Both
// finite requests and streaming exchanges create a fresh mTLS connection.
func (c *Client) requestContext(ctx context.Context) context.Context {
	if c.cancelDialWithRequest {
		return context.WithValue(ctx, ownerDialRequestKey{}, ctx)
	}
	return ctx
}

func New(config Config) (*Client, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	certificate := config.ClientCertificate
	fed := config.Federation
	if fed != nil {
		if fed.Audience != origin || origin != config.Origin || fed.ServerURI != config.PeerURI || fed.Credential == nil || fed.Permits == nil ||
			!fed.Permits(config.Path) || len(certificate.Certificate) != 0 || certificate.PrivateKey != nil || certificate.Leaf != nil ||
			config.ReadClientCertificate != nil || config.MinTLSVersion != tls.VersionTLS13 || config.RequireHTTP2 {
			return nil, ErrInvalidConfig
		}
	}
	if err != nil || !endpointPath.MatchString(config.Path) || path.Clean(config.Path) != config.Path ||
		!ValidPeerURI(config.PeerURI) || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		(fed == nil && (len(certificate.Certificate) == 0 || certificate.PrivateKey == nil)) || config.Timeout <= 0 ||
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

	if fed == nil {
		certificate.Certificate = slices.Clone(certificate.Certificate)
		for i, der := range certificate.Certificate {
			certificate.Certificate[i] = bytes.Clone(der)
		}
		certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
		certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
		if err != nil || certificate.Leaf.IsCA {
			return nil, ErrInvalidConfig
		}
	}
	var clientURI string
	var clientPin [sha256.Size]byte
	if config.ReadClientCertificate != nil {
		if len(certificate.Leaf.URIs) != 1 || certificate.Leaf.URIs[0] == nil {
			return nil, ErrInvalidConfig
		}
		clientURI = certificate.Leaf.URIs[0].String()
		if !ValidPeerURI(clientURI) || !MatchesPeerURI(certificate.Leaf, clientURI) ||
			!slices.Contains(certificate.Leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			return nil, ErrInvalidConfig
		}
		clientPin = sha256.Sum256(certificate.Leaf.RawSubjectPublicKeyInfo)
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(!config.RequireHTTP2)
	protocols.SetHTTP2(config.RequireHTTP2)
	nextProtocol := "http/1.1"
	if config.RequireHTTP2 {
		nextProtocol = "h2"
	}
	tlsConfig := &tls.Config{
		ServerName: endpoint.Hostname(), RootCAs: config.RootCAs.Clone(),
		MinVersion: config.MinTLSVersion, NextProtos: []string{nextProtocol},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!MatchesPeerURI(state.PeerCertificates[0], config.PeerURI) ||
				(config.PeerSPKISHA256 != ([sha256.Size]byte{}) && sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != config.PeerSPKISHA256) {
				return ErrUnavailable
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: config.Timeout}
	transport := &http.Transport{
		Protocols:              protocols,
		DisableKeepAlives:      true, // Each request has a fresh mTLS handshake.
		DisableCompression:     true,
		MaxConnsPerHost:        config.ConnectionLimit,
		MaxResponseHeaderBytes: 32 << 10,
	}
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// NewClientConn инициализирует обработчик h2 до вызова dial. Если
		// обработчик выключен, не отправляем данные через запасной протокол.
		if config.RequireHTTP2 && transport.TLSNextProto["h2"] == nil {
			return nil, ErrUnavailable
		}
		if config.CancelDialWithRequest {
			// net/http detaches dialing from the initiating request so an
			// idle pool can reuse the result. This transport uses fresh mTLS
			// and can release a connection as soon as its own request ends.
			request, ok := ctx.Value(ownerDialRequestKey{}).(context.Context)
			if !ok || ctx.Err() != nil {
				return nil, ErrUnavailable
			}
			bound, cancel := context.WithCancel(request)
			defer cancel()
			stop := context.AfterFunc(ctx, cancel)
			defer stop()
			ctx = bound
		}
		handshake := tlsConfig.Clone()
		requestedClientCertificate := false
		handshake.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if fed != nil {
				return nil, ErrUnavailable
			}
			current := certificate
			if config.ReadClientCertificate != nil {
				var err error
				current, err = readPinnedClientCertificate(request.Context(), config.ReadClientCertificate, clientURI, clientPin)
				if err != nil {
					return nil, err
				}
			}
			if err := request.SupportsCertificate(&current); err != nil {
				return nil, ErrUnavailable
			}
			requestedClientCertificate = true
			return &current, nil
		}
		dial := tls.Dialer{NetDialer: dialer, Config: handshake}
		conn, err := dial.DialContext(ctx, network, address)
		if err != nil {
			return nil, ErrUnavailable
		}
		if (fed == nil && !requestedClientCertificate) || (config.RequireHTTP2 && conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2") ||
			(config.CancelDialWithRequest && ctx.Err() != nil) {
			conn.Close()
			return nil, ErrUnavailable
		}
		return conn, nil
	}
	var exchange http.RoundTripper = transport
	if config.RequireHTTP2 {
		port := endpoint.Port()
		if port == "" {
			port = "443"
		}
		exchange = &ownerSingleConnTransport{transport: transport, address: net.JoinHostPort(endpoint.Hostname(), port),
			slots: make(chan struct{}, config.ConnectionLimit)}
	}
	client := &http.Client{
		Transport:     exchange,
		Timeout:       config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var token func(context.Context) (string, error)
	if fed != nil {
		token = fed.Credential
	}
	return &Client{
		federated: token, endpoint: endpoint.String(), http: client,
		requestLimit: config.RequestLimit, responseLimit: config.ResponseLimit,
		cancelDialWithRequest: config.CancelDialWithRequest,
	}, nil
}

func readPinnedClientCertificate(ctx context.Context, read func(context.Context) (tls.Certificate, error), uri string, pin [sha256.Size]byte) (tls.Certificate, error) {
	certificate, err := read(ctx)
	if err != nil || ctx.Err() != nil || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return tls.Certificate{}, ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != pin || !MatchesPeerURI(leaf, uri) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) {
		return tls.Certificate{}, ErrUnavailable
	}
	certificate.Leaf = leaf
	return certificate, nil
}

// ownerSingleConnTransport выполняет один обмен на отдельном h2-соединении.
// Повторная отправка бронирующего POST исключена и при ошибке потока.
type ownerSingleConnTransport struct {
	transport *http.Transport
	address   string
	slots     chan struct{}
}

func (t *ownerSingleConnTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case t.slots <- struct{}{}:
	case <-req.Context().Done():
		_ = req.Body.Close()
		return nil, ErrUnavailable
	}
	conn, err := t.transport.NewClientConn(req.Context(), "https", t.address)
	if err != nil {
		<-t.slots
		_ = req.Body.Close()
		return nil, ErrUnavailable
	}
	finish := sync.OnceFunc(func() {
		_ = conn.Close()
		<-t.slots
	})
	resp, err := conn.RoundTrip(req)
	if err != nil {
		finish()
		return nil, err
	}
	resp.Body = ownerConnectionBody{ReadCloser: resp.Body, finish: finish}
	return resp, nil
}

type ownerConnectionBody struct {
	io.ReadCloser
	finish func()
}

func (b ownerConnectionBody) Close() error {
	defer b.finish()
	return b.ReadCloser.Close()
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
	return matchesPeerURI(cert, want, false)
}

// MatchesOnlyURI requires this URI to be the sole GeneralName, including
// SAN types that x509.Certificate does not expose as parsed fields.
func MatchesOnlyURI(cert *x509.Certificate, want string) bool {
	return matchesPeerURI(cert, want, true)
}

func matchesPeerURI(cert *x509.Certificate, want string, exclusive bool) bool {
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
		if err != nil || len(rest) != 0 || (exclusive && len(names) != 1) {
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
	raw, _, err := c.post(ctx, payload, "", "", false)
	return raw, err
}

// PostStatus sends only the request body to a pinned mTLS endpoint. It returns
// the response body on HTTP 200 and only the status on failure.
func (c *Client) PostStatus(ctx context.Context, payload []byte) ([]byte, int, error) {
	return c.post(ctx, payload, "", "", true)
}

// PostAuthorized передаёт исходный bearer выделенному mTLS-читателю.
func (c *Client) PostAuthorized(ctx context.Context, payload []byte, bearer string) ([]byte, error) {
	if len(bearer) > ioriclient.MaxOriginalBearerBytes || !readBearer.MatchString(bearer) {
		return nil, ErrInvalidRequest
	}
	raw, _, err := c.post(ctx, payload, bearer, "", false)
	return raw, err
}

// PostAuthorizedStatus returns bounded JSON for HTTP 200 and only the status
// for client or server errors. It sends the original bearer without a mutation key.
func (c *Client) PostAuthorizedStatus(ctx context.Context, payload []byte, bearer string) ([]byte, int, error) {
	if len(bearer) > ioriclient.MaxOriginalBearerBytes || !readBearer.MatchString(bearer) {
		return nil, 0, ErrInvalidRequest
	}
	return c.post(ctx, payload, bearer, "", true)
}

// PostMutation sends the original bearer and idempotency key in one exchange
// with the pinned mTLS endpoint. It also returns a bounded JSON error response
// and its status so the caller can validate the application error contract.
func (c *Client) PostMutation(ctx context.Context, payload []byte, bearer, key string) ([]byte, int, error) {
	if !ioriclient.ValidMutationCredentials(bearer, key) {
		return nil, 0, ErrInvalidRequest
	}
	return c.post(ctx, payload, bearer, key, false)
}

// PostNoContent sends a JSON request and requires an unframed HTTP 204.
func (c *Client) PostNoContent(ctx context.Context, payload []byte) error {
	return c.postNoContent(ctx, payload, "")
}

// PostAuthorizedNoContent передаёт исходный bearer и принимает пустой HTTP 204.
func (c *Client) PostAuthorizedNoContent(ctx context.Context, payload []byte, bearer string) error {
	if len(bearer) > ioriclient.MaxOriginalBearerBytes || !readBearer.MatchString(bearer) {
		return ErrInvalidRequest
	}
	return c.postNoContent(ctx, payload, bearer)
}

func (c *Client) postNoContent(ctx context.Context, payload []byte, bearer string) error {
	resp, err := c.send(ctx, payload, bearer, "")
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

func (c *Client) post(ctx context.Context, payload []byte, bearer, key string, statusOnlyOnFailure bool) ([]byte, int, error) {
	resp, err := c.send(ctx, payload, bearer, key)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if ctx.Err() != nil || (status != http.StatusOK && ((!statusOnlyOnFailure && key == "") || status < 400 || status >= 600)) {
		return nil, 0, ErrUnavailable
	}
	if statusOnlyOnFailure && status != http.StatusOK {
		return nil, status, nil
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
	if c.federated != nil {
		if bearer != "" || key != "" {
			return nil, ErrInvalidConfig
		}
		var err error
		bearer, err = c.federated(ctx)
		if err != nil || ctx.Err() != nil || len(bearer) > ioriclient.MaxOriginalBearerBytes || !readBearer.MatchString(bearer) {
			return nil, ErrUnavailable
		}
	}
	req, err := http.NewRequestWithContext(c.requestContext(ctx), http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	return resp, nil
}

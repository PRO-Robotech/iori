// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ioriclient выполняет авторизованные HTTP-вызовы к настроенному Iori.
package ioriclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const (
	defaultRequestTimeout    = 15 * time.Second
	maxRequestBytes          = 256 << 10
	maxCABundleBytes         = 1 << 20
	vaultAuthorizationHeader = wirejson.VaultAuthorizationHeader
)

// MaxResponseBytes is the SDK's JSON response limit, including for local reads.
const MaxResponseBytes = 8 << 20

var (
	bearerToken   = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
	compactJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	environmentID = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	applicationID = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	kanameID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	opaqueToken   = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	idempotency   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$`)
)

// Credential содержит каноническую идентичность и удостоверение после проверки провайдером.
type Credential struct {
	Bearer        string
	SubjectID     string
	ClientID      string
	ActiveAccount string
}

// CredentialProvider предоставляется доверенным профилем проверки Kaname.
type CredentialProvider func(context.Context) (Credential, error)

type Config struct {
	Origin string
	CAFile string
	// Roots supplies installation trust loaded by a caller. It excludes CAFile.
	Roots       *x509.CertPool
	Credentials CredentialProvider
	// VaultCredentials is optional and is consulted only for Vault-capable calls.
	VaultCredentials CredentialProvider
	RequestTimeout   time.Duration
	// RetryRateLimitedReads enables bounded quota retries for ordinary GETs
	// and dependency retries for Vault metadata GETs. Credentials must pin
	// the initiating user and OAuth client across calls. Values are excluded.
	RetryRateLimitedReads bool
}

// Client привязан к HTTPS origin, политике TLS и провайдеру удостоверений одного профиля.
type Client struct {
	origin                url.URL
	credentials           CredentialProvider
	vaultCredentials      CredentialProvider
	timeout               time.Duration
	migrationTimeout      time.Duration
	retryRateLimitedReads bool
	reads                 http.RoundTripper
	writes                http.RoundTripper
}

// NormalizeOrigin приводит HTTPS origin профиля к единственной форме для сравнения.
func NormalizeOrigin(raw string) (string, error) {
	origin, err := parseOrigin(raw)
	return origin.String(), err
}

func parseOrigin(raw string) (url.URL, error) {
	invalid := inputError("Iori API requires an HTTPS origin")
	if strings.ContainsAny(raw, "?#\\") {
		return url.URL{}, invalid
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.RawPath != "" || (parsed.Path != "" && parsed.Path != "/") ||
		strings.HasSuffix(parsed.Host, ":") {
		return url.URL{}, invalid
	}

	host := strings.ToLower(parsed.Hostname())
	bracketed := strings.HasPrefix(parsed.Host, "[")
	if ip, err := netip.ParseAddr(host); err == nil {
		if (ip.Is6() != bracketed) || ip.Zone() != "" {
			return url.URL{}, invalid
		}
		host = ip.String()
	} else if bracketed || !validDNSHost(host) {
		return url.URL{}, invalid
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return url.URL{}, invalid
		}
		if number != 443 {
			return url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.FormatUint(number, 10))}, nil
		}
	}
	if bracketed {
		host = "[" + host + "]"
	}
	return url.URL{Scheme: "https", Host: host}, nil
}

func validDNSHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !nameform.OK(label) {
			return false
		}
	}
	return true
}

// New настраивает проверку имени сервера и цепочки системных CA либо указанного PEM.
func New(config Config) (*Client, error) {
	origin, err := parseOrigin(config.Origin)
	if err != nil {
		return nil, err
	}
	if config.Credentials == nil {
		return nil, inputError("Iori requires a verified credential provider")
	}
	if config.RequestTimeout < 0 {
		return nil, inputError("invalid Iori request timeout")
	}
	migrationTimeout := config.RequestTimeout
	if config.RequestTimeout == 0 {
		migrationTimeout = 23 * time.Second
		config.RequestTimeout = defaultRequestTimeout
	}
	roots := config.Roots
	if roots != nil {
		if config.CAFile != "" {
			return nil, inputError("Iori requires a single API CA trust source")
		}
		roots = roots.Clone()
	} else {
		roots, err = loadRoots(config.CAFile)
		if err != nil {
			return nil, err
		}
	}
	reads := newTransport(roots, false)
	writes := newTransport(roots, true)
	return &Client{
		origin: origin, credentials: config.Credentials, vaultCredentials: config.VaultCredentials,
		timeout: config.RequestTimeout, migrationTimeout: migrationTimeout, reads: reads, writes: writes,
		retryRateLimitedReads: config.RetryRateLimitedReads,
	}, nil
}

func newTransport(roots *x509.CertPool, mutation bool) *http.Transport {
	protocols := new(http.Protocols)
	// The Go HTTP/2 debug trace can log Authorization through GODEBUG.
	protocols.SetHTTP1(true)
	return &http.Transport{
		DialContext:            (&net.Dialer{Timeout: defaultRequestTimeout, KeepAlive: 30 * time.Second}).DialContext,
		Protocols:              protocols,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    defaultRequestTimeout,
		MaxIdleConns:           2,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     true,
		// Каждый вызов записи использует самостоятельное соединение HTTP/1.
		DisableKeepAlives: mutation,
	}
}

// NewSingleExchangeTransport использует доверие профиля и отдельное соединение для каждого запроса.
func NewSingleExchangeTransport(caFile string) (*http.Transport, error) {
	roots, err := loadRoots(caFile)
	if err != nil {
		return nil, err
	}
	return newTransport(roots, true), nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := trustedfile.Read(path, maxCABundleBytes, false)
	if err != nil {
		return nil, inputError("cannot read Iori CA bundle")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, inputError("invalid Iori CA bundle")
	}
	return roots, nil
}

func (c *Client) Origin() string {
	return c.origin.String()
}

// RequestTimeout is the maximum time allowed for one exchange. Callers
// coordinating several exchanges can reserve this time before starting one.
func (c *Client) RequestTimeout() time.Duration {
	return c.timeout
}

// CloseIdleConnections освобождает простаивающие соединения при завершении команды.
func (c *Client) CloseIdleConnections() {
	for _, exchange := range []http.RoundTripper{c.reads, c.writes} {
		if transport, ok := exchange.(interface{ CloseIdleConnections() }); ok {
			transport.CloseIdleConnections()
		}
	}
}

func (c *Client) do(
	ctx context.Context, method, path string, query url.Values, input []byte, key string,
) ([]byte, ResponseMeta, error) {
	if c.retryRateLimitedReads && method == http.MethodGet && input == nil && key == "" {
		return c.readWithRetry(ctx, path, query, readRetryPolicy{})
	}
	return c.doRequest(ctx, method, path, query, input, key, nil, "")
}

func (c *Client) doVault(
	ctx context.Context, method, path string, query url.Values, input []byte, key string,
) ([]byte, ResponseMeta, error) {
	var supplemental *requestCredential
	if c.vaultCredentials != nil {
		supplemental = &requestCredential{
			provider: c.vaultCredentials, header: vaultAuthorizationHeader,
			verificationError: "Iori Vault credential verification failed",
		}
	}
	return c.doRequest(ctx, method, path, query, input, key, supplemental, "")
}

type requestCredential struct {
	provider          CredentialProvider
	header            string
	verificationError string
	clientID          string
	primaryClientID   string
}

func (c *Client) doRequest(
	ctx context.Context, method, path string, query url.Values, input []byte, key string, supplemental *requestCredential, expectedSubjectID string,
) ([]byte, ResponseMeta, error) {
	return c.doRequestWithPreference(ctx, method, path, query, input, key, supplemental, expectedSubjectID, "")
}

func (c *Client) doRequestWithPreference(
	ctx context.Context, method, path string, query url.Values, input []byte, key string, supplemental *requestCredential,
	expectedSubjectID, preference string,
) ([]byte, ResponseMeta, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, ResponseMeta{}, transportError(err, false)
	}
	credential, err := c.credentials(ctx)
	if ctx.Err() != nil {
		return nil, ResponseMeta{}, transportError(ctx.Err(), false)
	}
	if err != nil || credential.SubjectID == "" || credential.ClientID == "" ||
		(expectedSubjectID != "" && credential.SubjectID != expectedSubjectID) ||
		len(credential.Bearer) > 16<<10 || !bearerToken.MatchString(credential.Bearer) {
		return nil, ResponseMeta{}, &requestError{message: "Iori credential verification failed", code: 3, cause: err}
	}
	var supplementalBearer string
	if supplemental != nil {
		other, err := supplemental.provider(ctx)
		if ctx.Err() != nil {
			return nil, ResponseMeta{}, transportError(ctx.Err(), false)
		}
		if err != nil || other.SubjectID != credential.SubjectID || other.ClientID == "" ||
			(supplemental.clientID != "" && supplemental.clientID != other.ClientID) ||
			(supplemental.primaryClientID != "" && supplemental.primaryClientID != credential.ClientID) ||
			other.Bearer == credential.Bearer || len(other.Bearer) > MaxOriginalBearerBytes || !compactJWT.MatchString(other.Bearer) {
			return nil, ResponseMeta{}, &requestError{message: supplemental.verificationError, code: 3}
		}
		supplementalBearer = other.Bearer
	}
	endpoint := c.origin
	endpoint.Path = path
	endpoint.RawQuery = query.Encode()
	var body io.Reader
	if input != nil {
		body = bytes.NewReader(input)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return nil, ResponseMeta{}, inputError("invalid Iori request")
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential.Bearer)
	if supplementalBearer != "" {
		req.Header.Set(supplemental.header, "Bearer "+supplementalBearer)
	}
	req.Header.Set("Accept", "application/json")
	if preference != "" {
		req.Header.Set("Prefer", preference)
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	transport := c.reads
	mutation := key != ""
	if mutation {
		req.Header.Set("Idempotency-Key", key)
		req.Close = true
		transport = c.writes
	}

	// RoundTrip выполняет один обмен с настроенным адресом, включая ответы 3xx.
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, ResponseMeta{Failure: ResponseTransportFailure}, transportError(err, mutation)
	}
	defer response.Body.Close()
	meta := responseMetadata(response.Header, response.StatusCode)
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		if mutation {
			return nil, meta, ambiguousMutation()
		}
		return nil, meta, protocolError("Iori returned a redirect")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		meta.Failure = ResponseBodyFailure
		return nil, meta, transportError(err, mutation)
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if len(raw) > MaxResponseBytes || mediaErr != nil || mediaType != "application/json" {
		return nil, meta, unexpectedResponse(response.StatusCode, mutation)
	}
	if response.StatusCode != http.StatusOK {
		return nil, meta, parseAPIError(raw, response.StatusCode, meta.Challenge, mutation)
	}
	return raw, meta, nil
}

func transportError(err error, mutation bool) error {
	if errors.Is(err, context.Canceled) {
		return &requestError{message: "Iori request canceled", code: 130, ambiguous: mutation}
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return protocolError("Iori TLS certificate verification failed")
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) && netErr.Op == "dial" {
		mutation = false
	}
	if mutation {
		return ambiguousMutation()
	}
	return &requestError{message: "Iori request transport is unavailable", code: 10}
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package observabilityhttp posts bounded queries to installed private backends.
package observabilityhttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	queryTimeout = 1500 * time.Millisecond

	VictoriaLogsURL   = "https://vlsingle-iori-observability.prt-observability.svc:9428/select/logsql/query"
	VictoriaStatsURL  = "https://vlsingle-iori-observability.prt-observability.svc:9428/select/logsql/stats_query_range"
	VictoriaExportURL = "https://vmsingle-iori-observability.prt-observability.svc:8428/api/v1/export"
)

var ErrUnavailable = errors.New("observability backend unavailable")

var errInvalidConfig = errors.New("observability requires an installed HTTPS query endpoint and verified TLS credentials")

type Config struct {
	URL        string
	PathSuffix string
	TLS        *tls.Config
	// LoadTLS is an alternative to TLS. It loads the installed trust and any client pair
	// at startup and again before every new request connection.
	LoadTLS       func() (*tls.Config, error)
	ReplyType     string
	MaxReplyBytes int64
}

// TenantResolver reads a reserved tenant for the authorized address. An
// unreserved application has no observations. It must never use tenant 0:0.
type TenantResolver func(context.Context, store.Address) (contract.Tenant, bool, error)

// ApplicationTenant carries either a local reservation for direct VictoriaLogs
// reads or the lookup identity required by a legacy resolver.
type ApplicationTenant struct {
	AccountID, ApplicationID string
	Victoria                 contract.Tenant
}

type Client struct {
	endpoint      string
	http          *http.Client
	replyType     string
	maxReplyBytes int64
}

func New(cfg Config) (*Client, error) {
	return newClient(cfg, false)
}

func newClient(cfg Config, proxyStats bool) (*Client, error) {
	parsed, err := url.Parse(cfg.URL)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" ||
		strings.ContainsAny(cfg.URL, "?#\\%") || path.Clean(parsed.Path) != parsed.Path ||
		cfg.PathSuffix == "" || !strings.HasSuffix(parsed.Path, cfg.PathSuffix) || cfg.ReplyType == "" ||
		cfg.MaxReplyBytes <= 0 || (cfg.TLS == nil) == (cfg.LoadTLS == nil) {
		return nil, errInvalidConfig
	}
	origin, err := ioriclient.NormalizeOrigin("https://" + parsed.Host)
	if err != nil {
		return nil, errors.New("observability requires a valid HTTPS origin")
	}

	credentials := cfg.TLS
	if cfg.LoadTLS != nil {
		if credentials, err = cfg.LoadTLS(); err != nil {
			return nil, err
		}
	}
	// Preserve the CA-only transport for the existing direct Victoria readers.
	direct := cfg.URL == VictoriaLogsURL || cfg.URL == VictoriaStatsURL || cfg.URL == VictoriaExportURL
	verify := func(config *tls.Config) (*tls.Config, error) { return verifiedClientTLS(config, direct) }
	if proxyStats {
		verify = verifiedProxyStatsTLS
	}
	verified, err := verify(credentials)
	if err != nil {
		return nil, err
	}

	// No environment proxy, redirects or caller-supplied headers cross this boundary.
	dialer := &net.Dialer{Timeout: queryTimeout}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: queryTimeout, ResponseHeaderTimeout: queryTimeout,
		MaxIdleConnsPerHost: 4, MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
	}
	if cfg.LoadTLS == nil {
		transport.TLSClientConfig = verified
	} else {
		// A previously authenticated connection would hide a broken or revoked
		// projection. Each private read opens a connection using the current files.
		transport.DisableKeepAlives = true
		transport.DialTLSContext = reloadTLS(cfg.LoadTLS, dialer, verify, proxyStats)
	}
	return &Client{
		endpoint: origin + parsed.EscapedPath(), replyType: cfg.ReplyType, maxReplyBytes: cfg.MaxReplyBytes,
		http: &http.Client{
			Transport: transport, Timeout: queryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func verifiedClientTLS(creds *tls.Config, direct bool) (*tls.Config, error) {
	if creds == nil || creds.InsecureSkipVerify || creds.RootCAs == nil || creds.RootCAs.Equal(x509.NewCertPool()) {
		return nil, errInvalidConfig
	}
	out := &tls.Config{RootCAs: creds.RootCAs.Clone(), MinVersion: max(creds.MinVersion, tls.VersionTLS12)}
	if direct {
		out.MinVersion = tls.VersionTLS13
	} else {
		if len(creds.Certificates) != 1 || len(creds.Certificates[0].Certificate) == 0 || creds.Certificates[0].PrivateKey == nil {
			return nil, errInvalidConfig
		}
		out.Certificates = creds.Certificates
	}
	return out, nil
}

func reloadTLS(load func() (*tls.Config, error), dialer *net.Dialer, verify func(*tls.Config) (*tls.Config, error), proxyStats bool) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		// A custom TLS dial must enforce its own handshake deadline.
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		credentials, err := load()
		if err != nil {
			return nil, err
		}
		config, err := verify(credentials)
		if err != nil {
			return nil, err
		}
		// The dialer verifies the chain and derives the TLS server name from the
		// fixed HTTPS endpoint. The TLS profile carries no session cache.
		requested := false
		if proxyStats {
			certificate := config.Certificates[0]
			config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := request.SupportsCertificate(&certificate); err != nil {
					return nil, err
				}
				requested = true
				return &certificate, nil
			}
		}
		secure := tls.Dialer{NetDialer: dialer, Config: config}
		connection, err := secure.DialContext(ctx, network, address)
		if err == nil && proxyStats && !requested {
			_ = connection.Close()
			return nil, ErrUnavailable
		}
		return connection, err
	}
}

// PostForm sends an installed query with server-derived tenant headers.
func (c *Client) PostForm(ctx context.Context, form url.Values, tenant *ApplicationTenant) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", c.replyType)
	if c.endpoint == VictoriaLogsURL || c.endpoint == VictoriaStatsURL {
		if tenant == nil || tenant.AccountID != "" || tenant.ApplicationID != "" ||
			tenant.Victoria.AccountID == 0 || tenant.Victoria.ProjectID == 0 {
			return nil, ErrUnavailable
		}
		request.Header.Set("AccountID", strconv.FormatUint(uint64(tenant.Victoria.AccountID), 10))
		request.Header.Set("ProjectID", strconv.FormatUint(uint64(tenant.Victoria.ProjectID), 10))
	} else if tenant != nil {
		if c.endpoint == VictoriaExportURL || tenant.AccountID == "" || tenant.ApplicationID == "" || tenant.Victoria != (contract.Tenant{}) {
			return nil, ErrUnavailable
		}
		request.Header.Set("X-Iori-Account-Id", tenant.AccountID)
		request.Header.Set("X-Iori-Application-Id", tenant.ApplicationID)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || err != nil || mediaType != c.replyType || response.ContentLength > c.maxReplyBytes {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, c.maxReplyBytes+1))
	if err != nil || int64(len(body)) > c.maxReplyBytes || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return body, nil
}

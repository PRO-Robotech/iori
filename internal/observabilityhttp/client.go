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
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const queryTimeout = 1500 * time.Millisecond

var ErrUnavailable = errors.New("observability backend unavailable")

var errInvalidConfig = errors.New("observability requires a fixed HTTPS query endpoint and dedicated mTLS credentials")

type Config struct {
	URL        string
	PathSuffix string
	TLS        *tls.Config
	// LoadTLS is an alternative to TLS. It loads the installed mTLS pair and roots
	// at startup and again before every new request connection.
	LoadTLS       func() (*tls.Config, error)
	ReplyType     string
	MaxReplyBytes int64
}

// ApplicationTenant names a proxy lookup key from an authorized Iori address.
type ApplicationTenant struct {
	AccountID, ApplicationID string
}

type Client struct {
	endpoint      string
	http          *http.Client
	replyType     string
	maxReplyBytes int64
}

func New(cfg Config) (*Client, error) {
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
	verified, err := verifiedClientTLS(credentials)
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
		transport.DialTLSContext = reloadTLS(cfg.LoadTLS, dialer)
	}
	return &Client{
		endpoint: origin + parsed.EscapedPath(), replyType: cfg.ReplyType, maxReplyBytes: cfg.MaxReplyBytes,
		http: &http.Client{
			Transport: transport, Timeout: queryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func verifiedClientTLS(creds *tls.Config) (*tls.Config, error) {
	if creds == nil || creds.InsecureSkipVerify || creds.RootCAs == nil ||
		creds.RootCAs.Equal(x509.NewCertPool()) || len(creds.Certificates) != 1 ||
		len(creds.Certificates[0].Certificate) == 0 || creds.Certificates[0].PrivateKey == nil {
		return nil, errInvalidConfig
	}
	return &tls.Config{
		RootCAs: creds.RootCAs.Clone(), Certificates: creds.Certificates, MinVersion: tls.VersionTLS12,
	}, nil
}

func reloadTLS(load func() (*tls.Config, error), dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		// A custom TLS dial must enforce its own handshake deadline.
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		credentials, err := load()
		if err != nil {
			return nil, err
		}
		config, err := verifiedClientTLS(credentials)
		if err != nil {
			return nil, err
		}
		// The dialer verifies the chain and derives the TLS server name from the
		// fixed HTTPS endpoint. The TLS profile carries no session cache.
		secure := tls.Dialer{NetDialer: dialer, Config: config}
		return secure.DialContext(ctx, network, address)
	}
}

// PostForm sends an installed query and optionally asks the private proxy to resolve its application tenant.
func (c *Client) PostForm(ctx context.Context, form url.Values, tenant *ApplicationTenant) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", c.replyType)
	if tenant != nil {
		request.Header.Set("X-Iori-Account-Id", tenant.AccountID)
		request.Header.Set("X-Iori-Application-Id", tenant.ApplicationID)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != c.replyType || response.ContentLength > c.maxReplyBytes {
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, c.maxReplyBytes+1))
	if err != nil || int64(len(body)) > c.maxReplyBytes || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return body, nil
}

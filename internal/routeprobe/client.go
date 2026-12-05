// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package routeprobe observes the public HTTPS path of a configured route.
package routeprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/http/httpguts"
)

const (
	// NonceHeader carries the challenge and RouteEdge's recorded echo.
	NonceHeader = "Iori-Probe-Nonce"

	requestIDHeader = "Iori-Request-Id"
	probeTimeout    = 5 * time.Second
	maxHeaders      = 64 << 10
	maxBody         = 1 << 20
)

var (
	errEndpoint = errors.New("invalid HTTPS probe endpoint")
	errRoots    = errors.New("missing HTTPS probe roots")
	errPeer     = errors.New("HTTPS probe peer lacks the exact DNS subject alternative name")
	errFraming  = errors.New("invalid HTTPS probe response framing")
	errID       = errors.New("invalid HTTPS probe request ID")
	errNonce    = errors.New("invalid HTTPS probe nonce")
	hostLabel   = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
)

// Client sends probes through the same fixed HTTPS endpoint on every call.
type Client struct {
	endpoint *url.URL
	address  string
	dialer   tls.Dialer
}

// New binds a probe to a configured endpoint and its trust roots.
func New(endpoint string, rootPool *x509.CertPool) (*Client, error) {
	target, address, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if rootPool == nil || rootPool.Equal(x509.NewCertPool()) {
		return nil, errRoots
	}
	hostname := target.Hostname()
	return &Client{
		endpoint: target,
		address:  address,
		dialer: tls.Dialer{Config: &tls.Config{
			ServerName: hostname,
			RootCAs:    rootPool.Clone(),
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"http/1.1"},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					!slices.ContainsFunc(state.PeerCertificates[0].DNSNames, func(name string) bool {
						return strings.EqualFold(name, hostname)
					}) {
					return errPeer
				}
				return nil
			},
		}},
	}, nil
}

// Probe reads one complete, successful response that echoes nonce and returns
// the RouteEdge ID for correlation with the completed request in the ledger.
func (c *Client) Probe(ctx context.Context, nonce string) (requestID string, status int, err error) {
	if !ValidNonce(nonce) {
		return "", 0, errNonce
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	conn, err := c.dialer.DialContext(ctx, "tcp", c.address)
	if err != nil {
		return "", 0, fmt.Errorf("connect HTTPS probe: %w", err)
	}
	defer conn.Close()
	// The dial context covers DNS through the TLS handshake. Apply the same
	// deadline and cancellation to the request and full response body.
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", 0, fmt.Errorf("set HTTPS probe deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	req := &http.Request{
		Method: http.MethodGet,
		URL:    c.endpoint,
		Host:   c.endpoint.Host,
		Header: http.Header{
			"User-Agent":    {""},
			"Cache-Control": {"no-cache, no-store"},
			"Pragma":        {"no-cache"},
			NonceHeader:     {nonce},
		},
		Close: true,
	}
	if err := req.Write(conn); err != nil {
		return "", 0, fmt.Errorf("write HTTPS probe: %w", err)
	}
	requestID, status, err = readResponse(conn, req, nonce)
	if ctx.Err() != nil {
		return "", 0, ctx.Err()
	}
	return requestID, status, err
}

func parseEndpoint(raw string) (*url.URL, string, error) {
	if len(raw) > 512 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "?#\\") {
		return nil, "", errEndpoint
	}
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] > '~' {
			return nil, "", errEndpoint
		}
	}
	target, err := url.Parse(raw)
	if err != nil || target.User != nil || target.Opaque != "" || target.String() != raw ||
		!validHostname(target.Hostname()) || (target.Path != "" && !ValidPath(target.EscapedPath())) {
		return nil, "", errEndpoint
	}
	hostname := target.Hostname()
	port := target.Port()
	if port == "" {
		if target.Host != hostname {
			return nil, "", errEndpoint
		}
		port = "443"
	} else {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != port || target.Host != hostname+":"+port {
			return nil, "", errEndpoint
		}
	}
	return target, net.JoinHostPort(hostname, port), nil
}

func validHostname(hostname string) bool {
	if len(hostname) > 253 || !strings.Contains(hostname, ".") {
		return false
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// ValidNonce recognizes the canonical spelling of an RFC 4122 version 4 UUID.
func ValidNonce(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

// ValidPath recognizes a nonempty canonical escaped path for a probe.
func ValidPath(escaped string) bool {
	if len(escaped) > 512 || !strings.HasPrefix(escaped, "/") || strings.HasPrefix(escaped, "//") {
		return false
	}
	decoded, err := url.PathUnescape(escaped)
	if err != nil || strings.ContainsAny(decoded, "\\\x00\r\n") ||
		(decoded != "/" && path.Clean(decoded) != strings.TrimSuffix(decoded, "/")) {
		return false
	}
	return (&url.URL{Path: decoded}).EscapedPath() == escaped
}

func readResponse(conn io.Reader, req *http.Request, nonce string) (string, int, error) {
	// Preserve the bounded wire headers: ReadResponse normalizes conflicting
	// transfer fields before returning, so its Header alone cannot detect them.
	var wire bytes.Buffer
	limited := &io.LimitedReader{R: io.TeeReader(conn, &wire), N: maxHeaders}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return "", 0, fmt.Errorf("read HTTPS probe headers: %w", err)
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor > 1 {
		return "", 0, errFraming
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("HTTPS probe returned status %d", resp.StatusCode)
	}
	raw := textproto.NewReader(bufio.NewReader(&wire))
	if _, err := raw.ReadLine(); err != nil {
		return "", 0, errFraming
	}
	headers, err := raw.ReadMIMEHeader()
	if err != nil {
		return "", 0, errFraming
	}
	if !validFraming(resp, headers) {
		return "", 0, errFraming
	}
	connection := headers.Values("Connection")
	echo := headers.Values(NonceHeader)
	if len(echo) != 1 || echo[0] != nonce || httpguts.HeaderValuesContainsToken(connection, NonceHeader) {
		return "", 0, errNonce
	}
	ids := headers.Values(requestIDHeader)
	if len(ids) != 1 || !ValidNonce(ids[0]) || httpguts.HeaderValuesContainsToken(connection, requestIDHeader) {
		return "", 0, errID
	}

	// Keep the same buffered reader, including body bytes already read.
	limited.R = conn
	limited.N = math.MaxInt64
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", 0, fmt.Errorf("read HTTPS probe body: %w", err)
	}
	if n > maxBody || len(resp.Trailer) != 0 || (resp.ContentLength >= 0 && n != resp.ContentLength) ||
		(resp.StatusCode == http.StatusResetContent && n != 0) {
		return "", 0, errFraming
	}
	if err := resp.Body.Close(); err != nil {
		return "", 0, fmt.Errorf("close HTTPS probe body: %w", err)
	}
	return ids[0], resp.StatusCode, nil
}

func validFraming(resp *http.Response, headers textproto.MIMEHeader) bool {
	lengths := headers.Values("Content-Length")
	transfer := headers.Values("Transfer-Encoding")
	if len(lengths) > 1 || len(headers.Values("Trailer")) != 0 ||
		(len(transfer) != 0 && (len(lengths) != 0 || resp.ProtoMinor != 1)) {
		return false
	}
	if resp.StatusCode == http.StatusNoContent {
		return len(lengths) == 0 && len(transfer) == 0
	}
	return resp.ContentLength <= maxBody &&
		(resp.ContentLength >= 0 || (len(resp.TransferEncoding) == 1 && resp.TransferEncoding[0] == "chunked"))
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	verifyPath           = "/v1/wal/verify"
	maxResponseBytes     = 16 << 10
	maxAuthoritySessions = 8
)

var (
	peerPattern       = regexp.MustCompile(`^spiffe://[a-z0-9._-]{1,255}((/[A-Za-z0-9._-]+)+)$`)
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
)

func newTransport(config Config) (string, *http.Client, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	peer := peerPattern.FindStringSubmatch(config.PeerURI)
	certificate := config.ClientCertificate
	if err != nil || config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		len(config.PeerURI) > 2048 || len(peer) == 0 || path.Clean(peer[1]) != peer[1] ||
		len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return "", nil, errInvalidConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return "", nil, errInvalidConfig
	}
	endpoint.Path = verifyPath
	certificate.Certificate = slices.Clone(certificate.Certificate)
	for i, der := range certificate.Certificate {
		certificate.Certificate[i] = bytes.Clone(der)
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || certificate.Leaf.IsCA {
		return "", nil, errInvalidConfig
	}

	tlsConfig := &tls.Config{
		ServerName: endpoint.Hostname(), RootCAs: config.RootCAs.Clone(),
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!matchesPeerURI(state.PeerCertificates[0], config.PeerURI) {
				return errUnavailable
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
						return nil, errUnavailable
					}
					requestedClientCertificate = true
					return &certificate, nil
				}
				dial := tls.Dialer{NetDialer: dialer, Config: handshake}
				conn, err := dial.DialContext(ctx, network, address)
				if err != nil {
					return nil, errUnavailable
				}
				if !requestedClientCertificate {
					conn.Close()
					return nil, errUnavailable
				}
				return conn, nil
			},
			Protocols:              protocols,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxConnsPerHost:        maxAuthoritySessions,
			MaxResponseHeaderBytes: 32 << 10,
		},
		Timeout:       config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return endpoint.String(), client, nil
}

func matchesPeerURI(cert *x509.Certificate, want string) bool {
	if cert.IsCA || cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || len(cert.URIs) != 1 {
		return false
	}
	// Compare the encoded SAN to keep URI spelling and reject empty fragments.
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

func (c *Client) read(ctx context.Context, packet wireRequest) ([]byte, error) {
	payload, err := json.Marshal(packet)
	if err != nil {
		return nil, errUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, errUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errUnavailable
	}
	if len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 ||
		resp.ContentLength > maxResponseBytes {
		return nil, errInvalidResponse
	}
	mediaType, parameters, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if charset, present := parameters["charset"]; err != nil || mediaType != "application/json" ||
		(present && !strings.EqualFold(charset, "utf-8")) {
		return nil, errInvalidResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, errUnavailable
	}
	if len(raw) > maxResponseBytes {
		return nil, errInvalidResponse
	}
	return raw, nil
}

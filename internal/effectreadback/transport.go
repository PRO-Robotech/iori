// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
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

const (
	maxOwnerBodyBytes   = 4 << 20
	maxOwnerConnections = 8
)

var (
	errOwnerConfig        = errors.New("invalid effect readback owner configuration")
	errOwnerUnavailable   = errors.New("effect readback owner unavailable")
	errOwnerResponseLimit = errors.New("effect readback owner response exceeds size limit")

	ownerPeerURI      = regexp.MustCompile(`^spiffe://[a-z0-9._-]{1,255}((/[A-Za-z0-9._-]+)+)$`)
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// OwnerConfig specifies a read-only client credential and the TLS identity of
// one owner from the installed catalogue.
type OwnerConfig struct {
	ID                string
	Origin            string
	PeerURI           string
	ClientCertificate tls.Certificate
	RootCAs           *x509.CertPool
}

type ownerConnection struct {
	endpoint         string
	client           *http.Client
	nativeJobOutcome *NativeJobOutcomeConfig
}

func newOwnerConnection(config OwnerConfig, timeout time.Duration) (*ownerConnection, error) {
	origin, err := ioriclient.NormalizeOrigin(config.Origin)
	if err != nil || config.ID == "" || !validOwnerPeerURI(config.PeerURI) || config.RootCAs == nil ||
		len(config.ClientCertificate.Certificate) == 0 || config.ClientCertificate.PrivateKey == nil || timeout <= 0 {
		return nil, errOwnerConfig
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, errOwnerConfig
	}
	endpoint.Path = "/v1/readback"

	certificate := config.ClientCertificate
	certificate.Certificate = slices.Clone(certificate.Certificate)
	for index, der := range certificate.Certificate {
		certificate.Certificate[index] = bytes.Clone(der)
	}
	certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, errOwnerConfig
	}
	certificate.SupportedSignatureAlgorithms = slices.Clone(certificate.SupportedSignatureAlgorithms)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    config.RootCAs.Clone(),
		ServerName: endpoint.Hostname(),
		NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
				!matchesOwnerPeer(state.PeerCertificates[0], config.PeerURI) {
				return errOwnerUnavailable
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: timeout}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &ownerConnection{
		endpoint: endpoint.String(),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					handshake := tlsConfig.Clone()
					requestedClientCertificate := false
					handshake.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
						if err := request.SupportsCertificate(&certificate); err != nil {
							return nil, errOwnerUnavailable
						}
						requestedClientCertificate = true
						return &certificate, nil
					}
					dial := tls.Dialer{NetDialer: dialer, Config: handshake}
					conn, err := dial.DialContext(ctx, network, address)
					if err != nil {
						return nil, errOwnerUnavailable
					}
					if !requestedClientCertificate {
						conn.Close()
						return nil, errOwnerUnavailable
					}
					return conn, nil
				},
				Protocols:              protocols,
				DisableKeepAlives:      true, // Authenticate each request with a fresh TLS handshake.
				DisableCompression:     true,
				MaxConnsPerHost:        maxOwnerConnections,
				MaxResponseHeaderBytes: 32 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func validOwnerPeerURI(raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	parts := ownerPeerURI.FindStringSubmatch(raw)
	return len(parts) != 0 && parts[1] == path.Clean(parts[1])
}

func matchesOwnerPeer(peer *x509.Certificate, want string) bool {
	if peer.IsCA || peer.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || len(peer.URIs) != 1 {
		return false
	}
	// Compare the encoded URI SAN. url.URL.String can omit an empty fragment.
	for _, extension := range peer.Extensions {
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

func (owner *ownerConnection) read(ctx context.Context, payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > maxOwnerBodyBytes || !utf8.Valid(payload) {
		return nil, errOwnerUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, owner.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, errOwnerUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := owner.client.Do(req)
	if err != nil {
		return nil, errOwnerUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		return nil, errOwnerResponseLimit
	}
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 ||
		len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil, errOwnerUnavailable
	}
	mediaType, parameters, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	if err != nil || mediaType != "application/json" || (hasCharset && !strings.EqualFold(charset, "utf-8")) {
		return nil, errOwnerUnavailable
	}
	if resp.ContentLength > maxOwnerBodyBytes {
		return nil, errOwnerResponseLimit
	}
	result, err := io.ReadAll(io.LimitReader(resp.Body, maxOwnerBodyBytes+1))
	if len(result) > maxOwnerBodyBytes {
		return nil, errOwnerResponseLimit
	}
	if err != nil || len(result) == 0 || !utf8.Valid(result) {
		return nil, errOwnerUnavailable
	}
	return result, nil
}

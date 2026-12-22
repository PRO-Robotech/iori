// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type PortalConfig struct {
	Version     int           `json:"version"`
	Origin      string        `json:"origin"`
	APIOrigin   string        `json:"apiOrigin"`
	APICAFile   string        `json:"apiCaFile,omitempty"`
	LoginOnly   bool          `json:"loginOnly,omitempty"`
	AllowedACRs []string      `json:"allowedAcrs"`
	HTTPS       HTTPSListener `json:"https"`
	Kaname      PortalKaname  `json:"kaname"`
}

type PortalKaname struct {
	Origin            string                   `json:"origin"`
	Issuer            string                   `json:"issuer"`
	Audience          string                   `json:"audience"`
	ClientID          string                   `json:"clientId,omitempty"`
	ClientIDFile      string                   `json:"clientIdFile,omitempty"`
	EnrollmentReceipt string                   `json:"enrollmentReceipt,omitempty"`
	ClientSecretFile  string                   `json:"clientSecretFile"`
	OAuthCAFile       string                   `json:"oauthCaFile"`
	Keys              []ioricred.KeyConfig     `json:"keys"`
	UseIssuerJWKS     bool                     `json:"useIssuerJwks,omitempty"`
	IntrospectionURL  string                   `json:"introspectionUrl"`
	IAMAddress        string                   `json:"iamAddress"`
	InspectionTLS     MTLS                     `json:"inspectionTls"`
	SessionRevocation *KanameSessionRevocation `json:"sessionRevocation,omitempty"`
	Timeout           Duration                 `json:"timeout"`
}

// OpenPortal prepares a standalone HTTPS bridge. It opens no ports until the
// caller starts the server and uses only the configured human Kaname client.
func OpenPortal(path string) (*http.Server, func() error, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted CLI portal configuration")
	}
	defer clear(raw)
	var cfg PortalConfig
	if err := decodeStrictJSON(raw, &cfg, "CLI portal configuration"); err != nil {
		return nil, nil, err
	}
	if cfg.Version != 1 || !exactHTTPSOrigin(cfg.Origin) || !exactHTTPSOrigin(cfg.APIOrigin) {
		return nil, nil, errors.New("CLI portal configuration requires version 1 and exact portal and API origins")
	}
	if cfg.LoginOnly && (cfg.APICAFile != "" || cfg.Origin == cfg.APIOrigin || cfg.Kaname.Audience == cfg.APIOrigin) {
		return nil, nil, errors.New("login-only CLI portal requires a distinct origin and audience, with no Iori API CA")
	}
	host, port, err := net.SplitHostPort(cfg.HTTPS.Address)
	number, invalidPort := strconv.ParseUint(port, 10, 16)
	if err != nil || invalidPort != nil || number == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
		return nil, nil, errors.New("CLI portal HTTPS requires an explicit TCP address and port")
	}
	certificate, err := loadKeyPair(cfg.HTTPS.CertificateFile, cfg.HTTPS.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	var apiRoots *x509.CertPool
	if cfg.APICAFile != "" {
		apiRoots, err = LoadRoots(cfg.APICAFile)
		if err != nil {
			return nil, nil, errors.New("could not load trusted Iori API CA bundle")
		}
	}
	client, err := cfg.Kaname.loadOAuthClient()
	if err != nil {
		return nil, nil, err
	}
	defer clear(client.secret)
	profile := CLILoginProfile{Origin: cfg.Origin, AllowedACRs: cfg.AllowedACRs, Kaname: cfg.Kaname}
	handler, closePortal, err := profile.open(cfg.APIOrigin, client, portalTLSProfile{oauthPeer: portalOAuthGateway}, !cfg.LoginOnly, apiRoots, nil)
	if err != nil {
		return nil, nil, err
	}
	return &http.Server{
		Addr: cfg.HTTPS.Address, Handler: handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}, closePortal, nil
}

type portalOAuthClient struct {
	id     string
	secret []byte
}

func (c PortalKaname) loadOAuthClient() (portalOAuthClient, error) {
	clientID, err := c.oauthClientID()
	if err != nil {
		return portalOAuthClient{}, err
	}
	secret, err := readMaterial(c.ClientSecretFile, 4<<10, true)
	if err != nil {
		return portalOAuthClient{}, errors.New("could not read trusted Kaname OAuth client secret")
	}
	value := bytes.TrimSuffix(bytes.TrimSuffix(secret, []byte("\n")), []byte("\r"))
	if len(value) == 0 || !utf8.Valid(value) || bytes.ContainsAny(value, "\x00\r\n") {
		clear(secret)
		return portalOAuthClient{}, errors.New("Kaname OAuth client secret file must contain one nonempty value")
	}
	return portalOAuthClient{id: clientID, secret: value}, nil
}

type portalOAuthPeer uint8

const (
	portalOAuthKaname portalOAuthPeer = iota
	portalOAuthGateway
)

type portalTLSProfile struct {
	oauthPeer portalOAuthPeer
	systemCA  bool
}

func (c PortalKaname) openClient(redirectURI string, client portalOAuthClient, profile portalTLSProfile) (*cliportal.Kaname, error) {
	admission := access.KanameConfig{
		IntrospectionURL: c.IntrospectionURL, IAMAddress: c.IAMAddress, Issuer: c.Issuer, Audience: c.Audience,
		PortalClientID: client.id, Timeout: c.Timeout.Value(),
	}
	if c.SessionRevocation != nil {
		if c.SessionRevocation.Address == "" {
			return nil, errors.New("sessionRevocation requires an explicit gRPC address")
		}
		admission.RevocationAddress = c.SessionRevocation.Address
	}
	return cliportal.NewKaname(cliportal.KanameConfig{
		Origin: c.Origin, RedirectURI: redirectURI, ClientID: client.id, ClientSecret: string(client.secret),
		ReadTLS: c.tlsMaterial(profile), Timeout: c.Timeout.Value(),
		TokenProfile: ioricred.Config{
			Issuer: c.Issuer, Audience: c.Audience, PortalClientID: client.id, Keys: c.Keys,
			ReadKeyPEM: func(path string, limit int) ([]byte, error) { return readMaterial(path, limit, false) },
		},
		LiveAdmission: admission, UseIssuerJWKS: c.UseIssuerJWKS,
	})
}

func (c PortalKaname) tlsMaterial(profile portalTLSProfile) func() (cliportal.KanameTLSMaterial, error) {
	// A plan supplied independently of the bundle also selects the system
	// issuer rules when a standalone portal has no embedded runtime profile.
	_, rotationScheduled := os.LookupEnv("IORI_SYSTEM_CA_ROTATION")
	systemCA := profile.systemCA || rotationScheduled
	directOAuth := profile.oauthPeer == portalOAuthKaname
	// The portal serializes reads. Keep the installed URI for each lane
	// across key and certificate changes.
	var inspectionURI, revocationURI string
	return func() (cliportal.KanameTLSMaterial, error) {
		now := time.Now()
		raw, err := readMaterial(c.OAuthCAFile, maxCertificateSize, false)
		if err != nil {
			return cliportal.KanameTLSMaterial{}, errKanameTLS
		}
		oauthRoots, err := portalTLSRoots(raw, now, systemCA && directOAuth)
		if err != nil {
			return cliportal.KanameTLSMaterial{}, err
		}
		oauth := &tls.Config{RootCAs: oauthRoots, MinVersion: tls.VersionTLS12}
		oauthDeadline := ownerhttp.SystemChainDeadline
		if directOAuth {
			oauth.VerifyConnection = checkKanamePeer
		} else {
			oauthDeadline = portalGatewayDeadline
		}
		primary, deadline, err := portalInspectionTLS(c.InspectionTLS, &inspectionURI, now, systemCA)
		if err != nil || (systemCA && directOAuth && !oauthRoots.Equal(primary.RootCAs)) {
			return cliportal.KanameTLSMaterial{}, errKanameTLS
		}
		material := cliportal.KanameTLSMaterial{
			OAuth: oauth, OAuthPeerDeadline: oauthDeadline,
			Admission: access.KanameTLSMaterial{Primary: primary, Deadline: deadline},
		}
		if c.SessionRevocation != nil {
			revocation, deadline, err := portalInspectionTLS(c.SessionRevocation.TLS, &revocationURI, now, systemCA)
			if err != nil || (systemCA && !primary.RootCAs.Equal(revocation.RootCAs)) {
				return cliportal.KanameTLSMaterial{}, errKanameTLS
			}
			material.Admission.Revocation = revocation
			if deadline.Before(material.Admission.Deadline) {
				material.Admission.Deadline = deadline
			}
		}
		return material, nil
	}
}

// The terminating Gateway has its own HTTPS chain. TLS has already verified
// its exact hostname and configured roots before this runs.
func portalGatewayDeadline(state tls.ConnectionState, now time.Time) time.Time {
	for _, chain := range state.VerifiedChains {
		if ownerhttp.CertificateChainValidAt(chain, now) {
			return portalChainExpiry(chain)
		}
	}
	return time.Time{}
}

func portalChainExpiry(chain []*x509.Certificate) time.Time {
	deadline := chain[0].NotAfter
	for _, certificate := range chain[1:] {
		if certificate.NotAfter.Before(deadline) {
			deadline = certificate.NotAfter
		}
	}
	return deadline
}

func portalInspectionTLS(files MTLS, identity *string, now time.Time, systemCA bool) (*tls.Config, time.Time, error) {
	cert, roots, err := portalInspectionMaterial(files, now, systemCA)
	if err != nil || cert.Leaf == nil || cert.Leaf.IsCA || len(cert.Leaf.URIs) != 1 {
		return nil, time.Time{}, errKanameTLS
	}
	uri := cert.Leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesOnlyURI(cert.Leaf, uri) || (*identity != "" && uri != *identity) {
		return nil, time.Time{}, errKanameTLS
	}
	var deadline time.Time
	if systemCA {
		chain := systemIdentityChain(&cert, roots, uri, x509.ExtKeyUsageClientAuth, now)
		deadline = ownerhttp.SystemIdentityDeadline(cert.Leaf, [][]*x509.Certificate{chain}, now)
	} else {
		// With separate issuers, Kaname validates the client chain against
		// its own CA. The projected roots here authenticate the server.
		chain := []*x509.Certificate{cert.Leaf}
		for _, der := range cert.Certificate[1:] {
			issued, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, time.Time{}, errKanameTLS
			}
			chain = append(chain, issued)
		}
		if ownerhttp.CertificateChainValidAt(chain, now) {
			deadline = portalChainExpiry(chain)
		}
	}
	if !now.Before(deadline) {
		return nil, time.Time{}, errKanameTLS
	}
	*identity = uri
	return &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, VerifyConnection: checkKanamePeer}, deadline, nil
}

func portalInspectionMaterial(files MTLS, now time.Time, systemCA bool) (tls.Certificate, *x509.CertPool, error) {
	paths := [3]kanameTLSFile{{files.CAFile, maxCertificateSize, false}, {files.CertificateFile, maxCertificateSize, false}, {files.KeyFile, maxPrivateKeySize, true}}
	for _, file := range paths {
		if !validMaterialPath(file.path) {
			return tls.Certificate{}, nil, errKanameTLS
		}
	}
	var raw [3][]byte
	defer func() { clear(raw[2]) }()
	directory := filepath.Dir(files.CAFile)
	if directory == filepath.Dir(files.CertificateFile) && directory == filepath.Dir(files.KeyFile) {
		material, err := readSystemKanameTLS(paths)
		raw = material
		if err != nil {
			return tls.Certificate{}, nil, err
		}
	} else {
		for i, file := range paths {
			contents, err := readMaterial(file.path, file.limit, file.secret)
			if err != nil {
				return tls.Certificate{}, nil, err
			}
			raw[i] = contents
		}
	}
	pair, err := parseKeyPair(raw[1], raw[2])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots, err := portalTLSRoots(raw[0], now, systemCA)
	return pair, roots, err
}

func portalTLSRoots(raw []byte, now time.Time, systemCA bool) (*x509.CertPool, error) {
	if systemCA {
		return ownerhttp.SystemRoots(raw, now)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errKanameTLS
	}
	return roots, nil
}

func (c PortalKaname) oauthClientID() (string, error) {
	if c.ClientIDFile == "" && c.EnrollmentReceipt == "" {
		return c.ClientID, nil
	}
	if c.ClientID != "" || !validMaterialPath(c.ClientIDFile) || !validMaterialPath(c.EnrollmentReceipt) ||
		c.ClientIDFile == c.EnrollmentReceipt {
		return "", errors.New("portal requires distinct enrollment receipt and client ID projection files")
	}
	// The receipt is local to this Pod and mounted writable only in the init container.
	receipt, err := os.ReadFile(c.EnrollmentReceipt)
	if err != nil || !kanameauthority.ValidInteractiveOAuthClientID(string(receipt)) {
		return "", errors.New("confirmed portal client ID is unavailable")
	}
	projected, err := readMaterial(c.ClientIDFile, 128, false)
	if err != nil || !bytes.Equal(projected, receipt) {
		return "", errors.New("projected portal client ID differs from the confirmed enrollment")
	}
	return string(receipt), nil
}

func exactHTTPSOrigin(value string) bool {
	origin, err := ioriclient.NormalizeOrigin(value)
	return err == nil && origin == value
}

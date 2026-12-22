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
	handler, closePortal, err := profile.open(cfg.APIOrigin, client, !cfg.LoginOnly, apiRoots, nil)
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

func (c PortalKaname) openClient(redirectURI string, client portalOAuthClient) (*cliportal.Kaname, error) {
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
		ReadTLS: c.tlsMaterial(), Timeout: c.Timeout.Value(),
		TokenProfile: ioricred.Config{
			Issuer: c.Issuer, Audience: c.Audience, PortalClientID: client.id, Keys: c.Keys,
			ReadKeyPEM: func(path string, limit int) ([]byte, error) { return readMaterial(path, limit, false) },
		},
		LiveAdmission: admission, UseIssuerJWKS: c.UseIssuerJWKS,
	})
}

func (c PortalKaname) tlsMaterial() func() (cliportal.KanameTLSMaterial, error) {
	// The portal serializes reads. Pin each installed client identity across
	// key and certificate changes, with independent identities per lane.
	var inspectionURI, revocationURI string
	return func() (cliportal.KanameTLSMaterial, error) {
		roots, err := LoadRoots(c.OAuthCAFile)
		if err != nil {
			return cliportal.KanameTLSMaterial{}, err
		}
		now := time.Now()
		primary, deadline, err := portalInspectionTLS(c.InspectionTLS, &inspectionURI, now)
		if err != nil {
			return cliportal.KanameTLSMaterial{}, err
		}
		material := cliportal.KanameTLSMaterial{
			OAuth:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, VerifyConnection: checkKanamePeer},
			Admission: access.KanameTLSMaterial{Primary: primary, Deadline: deadline},
		}
		if c.SessionRevocation != nil {
			revocation, deadline, err := portalInspectionTLS(c.SessionRevocation.TLS, &revocationURI, now)
			if err != nil {
				return cliportal.KanameTLSMaterial{}, err
			}
			material.Admission.Revocation = revocation
			if deadline.Before(material.Admission.Deadline) {
				material.Admission.Deadline = deadline
			}
		}
		return material, nil
	}
}

func portalInspectionTLS(files MTLS, identity *string, now time.Time) (*tls.Config, time.Time, error) {
	cert, roots, err := portalInspectionMaterial(files)
	if err != nil || cert.Leaf == nil || cert.Leaf.IsCA || len(cert.Leaf.URIs) != 1 {
		return nil, time.Time{}, errKanameTLS
	}
	uri := cert.Leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesOnlyURI(cert.Leaf, uri) || (*identity != "" && uri != *identity) {
		return nil, time.Time{}, errKanameTLS
	}
	// Kaname validates the client issuer using its own CA. The portal projects
	// the server CA and the client pair, whose issuers can be distinct.
	deadline := cert.Leaf.NotAfter
	for _, der := range cert.Certificate {
		issued, err := x509.ParseCertificate(der)
		if err != nil || now.Before(issued.NotBefore) || !now.Before(issued.NotAfter) {
			return nil, time.Time{}, errKanameTLS
		}
		if issued.NotAfter.Before(deadline) {
			deadline = issued.NotAfter
		}
	}
	*identity = uri
	return &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, VerifyConnection: checkKanamePeer}, deadline, nil
}

func portalInspectionMaterial(files MTLS) (tls.Certificate, *x509.CertPool, error) {
	directory := filepath.Dir(files.CAFile)
	if directory != filepath.Dir(files.CertificateFile) || directory != filepath.Dir(files.KeyFile) {
		cfg, err := files.Load()
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		return cfg.Certificates[0], cfg.RootCAs, nil
	}
	paths := [3]kanameTLSFile{{files.CAFile, maxCertificateSize, false}, {files.CertificateFile, maxCertificateSize, false}, {files.KeyFile, maxPrivateKeySize, true}}
	for _, file := range paths {
		if !validMaterialPath(file.path) {
			return tls.Certificate{}, nil, errKanameTLS
		}
	}
	raw, err := readSystemKanameTLS(paths)
	defer clear(raw[2])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := parseKeyPair(raw[1], raw[2])
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw[0]) {
		return tls.Certificate{}, nil, errKanameTLS
	}
	return pair, roots, nil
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

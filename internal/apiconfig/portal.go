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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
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
	store, err := cliportal.NewSessionStore(cliportal.SessionConfig{
		PortalOrigin: cfg.Origin, APIOrigins: []string{cfg.APIOrigin}, AllowedACRs: cfg.AllowedACRs,
	})
	if err != nil {
		return nil, nil, err
	}
	kaname, err := cfg.Kaname.open(cfg.Origin + cliportal.KanameOAuthCallbackPath)
	if err != nil {
		return nil, nil, err
	}
	var handler *cliportal.Handler
	if cfg.LoginOnly {
		handler, err = cliportal.NewLoginHandler(cfg.Origin, store, kaname)
	} else {
		handler, err = cliportal.NewHandler(cfg.Origin, store, kaname, cfg.APIOrigin, apiRoots)
	}
	if err != nil {
		_ = kaname.Close()
		return nil, nil, err
	}
	return &http.Server{
			Addr: cfg.HTTPS.Address, Handler: handler,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second,
			IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
			ErrorLog: log.New(io.Discard, "", 0),
		}, func() error {
			handler.CloseIdleConnections()
			return kaname.Close()
		}, nil
}

func (c PortalKaname) open(redirectURI string) (*cliportal.Kaname, error) {
	clientID, err := c.oauthClientID()
	if err != nil {
		return nil, err
	}
	secret, err := readMaterial(c.ClientSecretFile, 4<<10, true)
	if err != nil {
		return nil, errors.New("could not read trusted Kaname OAuth client secret")
	}
	defer clear(secret)
	value := bytes.TrimSuffix(bytes.TrimSuffix(secret, []byte("\n")), []byte("\r"))
	if len(value) == 0 || !utf8.Valid(value) || bytes.ContainsAny(value, "\x00\r\n") {
		return nil, errors.New("Kaname OAuth client secret file must contain one nonempty value")
	}
	roots, err := LoadRoots(c.OAuthCAFile)
	if err != nil {
		return nil, err
	}
	inspectionTLS, err := c.InspectionTLS.Load()
	if err != nil {
		return nil, err
	}
	admission := access.KanameConfig{
		IntrospectionURL: c.IntrospectionURL, IAMAddress: c.IAMAddress, Issuer: c.Issuer, Audience: c.Audience,
		PortalClientID: clientID, Timeout: c.Timeout.Value(), TLSConfig: inspectionTLS,
	}
	if err := c.SessionRevocation.configure(&admission); err != nil {
		return nil, err
	}
	return cliportal.NewKaname(cliportal.KanameConfig{
		Origin: c.Origin, RedirectURI: redirectURI, ClientID: clientID, ClientSecret: string(value),
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Timeout: c.Timeout.Value(),
		TokenProfile: ioricred.Config{
			Issuer: c.Issuer, Audience: c.Audience, PortalClientID: clientID, Keys: c.Keys,
			ReadKeyPEM: func(path string, limit int) ([]byte, error) { return readMaterial(path, limit, false) },
		},
		LiveAdmission: admission, UseIssuerJWKS: c.UseIssuerJWKS,
	})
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/store"
)

type registryOwnerConfiguration struct {
	Version        int                        `json:"version"`
	Listen         ControllerListener         `json:"listen"`
	InstallationID string                     `json:"installationId"`
	RegistryID     string                     `json:"registryId"`
	CallerURI      string                     `json:"callerUri"`
	Timeout        Duration                   `json:"timeout"`
	Upstream       registryOwnerUpstream      `json:"upstream"`
	Profiles       map[string]PlatformProfile `json:"profiles"`
	Scopes         []registryOwnerScope       `json:"scopes"`
}

type registryOwnerUpstream struct {
	Origin       string `json:"origin"`
	CAFile       string `json:"caFile"`
	Username     string `json:"username,omitempty"`
	PasswordFile string `json:"passwordFile,omitempty"`
}

type registryOwnerScope struct {
	Environment  EnvironmentProfile `json:"environment"`
	Repositories []string           `json:"repositories"`
}

// OpenRegistryOwner loads the separate metadata owner's protected installation
// profile. The returned HTTPS server accepts only verified mTLS callers.
func OpenRegistryOwner(path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted registry owner configuration")
	}
	defer clear(raw)
	var cfg registryOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "registry owner configuration"); err != nil {
		return nil, nil, err
	}
	if cfg.Version != 1 {
		return nil, nil, errors.New("registry owner configuration requires version 1")
	}
	if cfg.Timeout.Value() <= 0 {
		return nil, nil, errors.New("registry owner configuration requires a positive timeout")
	}
	host, port, splitErr := net.SplitHostPort(cfg.Listen.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if splitErr != nil || portErr != nil || number == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
		return nil, nil, errors.New("registry owner requires an explicit TCP address and port")
	}
	cert, err := loadKeyPair(cfg.Listen.CertificateFile, cfg.Listen.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	trustedCallers, err := LoadRoots(cfg.Listen.ClientCAFile)
	if err != nil {
		return nil, nil, err
	}
	scopes := make(map[store.Address]registry.OwnerScope, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		env := scope.Environment
		address := store.Address{AccountID: env.AccountID, ProjectID: env.ProjectID,
			ApplicationID: env.ApplicationID, EnvironmentID: env.EnvironmentID}
		if _, duplicate := scopes[address]; duplicate {
			return nil, nil, errors.New("registry owner requires unique environment scopes")
		}
		scopes[address] = registry.OwnerScope{PlatformProfileID: env.ProfileID, Repositories: scope.Repositories}
	}
	profiles := make(map[string]registry.PlatformProfile, len(cfg.Profiles))
	for id, profile := range cfg.Profiles {
		configured := registry.PlatformProfile{Platforms: profile.Platforms}
		if profile.TrustedBuild != nil {
			configured.TrustedBuild = &registry.TrustedBuildPolicy{ID: profile.TrustedBuild.ID, Revision: profile.TrustedBuild.Revision}
		}
		profiles[id] = configured
	}
	backend, err := cfg.Upstream.open(cfg.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	handler, err := registry.NewOwner(registry.OwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.CallerURI, RegistryID: cfg.RegistryID,
		Timeout: cfg.Timeout.Value(), Profiles: profiles, Environments: scopes,
	}, backend)
	if err != nil {
		backend.Close()
		return nil, nil, err
	}
	return &http.Server{
		Addr: cfg.Listen.Address, Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert}, ClientCAs: trustedCallers, ClientAuth: tls.RequireAndVerifyClientCert,
			MinVersion: tls.VersionTLS12,
		},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10*time.Second + cfg.Timeout.Value(),
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}, backend.Close, nil
}

func (upstream registryOwnerUpstream) open(timeout time.Duration) (*registry.OCIBackend, error) {
	if (upstream.Username == "") != (upstream.PasswordFile == "") {
		return nil, errors.New("registry upstream requires both a username and a password file")
	}
	ca, err := LoadRoots(upstream.CAFile)
	if err != nil {
		return nil, err
	}
	var password string
	if upstream.PasswordFile != "" {
		raw, err := readMaterial(upstream.PasswordFile, 4<<10, true)
		if err != nil {
			return nil, errors.New("could not read trusted registry upstream password")
		}
		defer clear(raw)
		value := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		if len(value) == 0 || !utf8.Valid(value) || bytes.ContainsAny(value, "\x00\r\n") {
			return nil, errors.New("registry upstream password file must contain one nonempty value")
		}
		password = string(value)
	}
	return registry.NewOCIBackend(registry.OCIConfig{
		Origin: upstream.Origin, RootCAs: ca, Timeout: timeout, Username: upstream.Username, Password: password,
	})
}

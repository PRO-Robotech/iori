// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package apiconfig loads the Iori API's operator-owned startup configuration.
package apiconfig

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxConfigSize = 64 << 10

var installationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Config contains file references and settings. Loaded credentials and key
// material are kept outside this structure.
type Config struct {
	Version                  int                             `json:"version"`
	InstallationID           string                          `json:"installationId"`
	Public                   HTTPSListener                   `json:"public"`
	CLILogin                 *CLILoginConfig                 `json:"cliLogin,omitempty"`
	Private                  ControllerListener              `json:"private"`
	Ops                      OpsListener                     `json:"ops"`
	Maintenance              *MaintenanceConfig              `json:"maintenance,omitempty"`
	VaultProjectionAuthority *VaultProjectionAuthorityConfig `json:"vaultProjectionAuthority,omitempty"`
	WorkloadObservations     *workloadObservationSettings    `json:"workloadObservations,omitempty"`
	CNPGKindWriterFence      *cnpgKindWriterFenceProfile     `json:"cnpgKindWriterFence,omitempty"`
	ShutdownTimeout          Duration                        `json:"shutdownTimeout"`
	Database                 Database                        `json:"database"`
	PreconditionKeys         KeyRing                         `json:"preconditionKeys"`
	CursorKeys               KeyRing                         `json:"cursorKeys"`
	VaultDigestKeys          KeyRing                         `json:"vaultDigestKeys"`
	Runtime                  RuntimeConfig                   `json:"runtime"`
	Platform                 PlatformConfig                  `json:"platform"`

	DatabaseEnrollmentDirectory *databaseEnrollmentDirectoryProfile `json:"databaseEnrollmentDirectory,omitempty"`
}

type HTTPSListener struct {
	Address         string `json:"address"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
}

type ControllerListener struct {
	Address         string `json:"address"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	ClientCAFile    string `json:"clientCAFile"`
}

type OpsListener struct {
	Address string `json:"address"`
}

type Database struct {
	DSNFile string `json:"dsnFile"`
	CAFile  string `json:"caFile"`
}

// KeyRing maps versions to files containing raw key bytes.
type KeyRing struct {
	Active string            `json:"active"`
	Files  map[string]string `json:"files"`
}

// Duration represents a positive duration encoded as a Go duration string.
type Duration time.Duration

func (d Duration) Value() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalText(raw []byte) error {
	duration, err := time.ParseDuration(string(raw))
	if err != nil || duration <= 0 {
		return errors.New("expected a positive duration")
	}
	*d = Duration(duration)
	return nil
}

// Load reads the single versioned JSON object at path. The API material is
// opened separately during startup. Errors expose only schema labels.
func Load(path string) (Config, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return Config{}, errors.New("could not read trusted API configuration")
	}
	defer clear(raw)
	var cfg Config
	if err := decodeConfig(raw, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return Config{}, err
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	if c.Version != 1 {
		return errors.New("API configuration requires version 1")
	}
	if !installationIDPattern.MatchString(c.InstallationID) {
		return errors.New("invalid installationId in API configuration")
	}
	if c.ShutdownTimeout.Value() <= 0 {
		return errors.New("API configuration requires a positive shutdownTimeout")
	}
	for _, listener := range []struct{ name, address string }{
		{"public", c.Public.Address},
		{"private", c.Private.Address},
		{"ops", c.Ops.Address},
	} {
		host, port, err := net.SplitHostPort(listener.address)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || number == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
			return fmt.Errorf("%s requires an explicit TCP address and port", listener.name)
		}
	}
	if c.Public.Address == c.Private.Address || c.Public.Address == c.Ops.Address || c.Private.Address == c.Ops.Address {
		return errors.New("API listeners require distinct addresses")
	}
	for _, file := range []struct{ field, path string }{
		{"public.certificateFile", c.Public.CertificateFile},
		{"public.keyFile", c.Public.KeyFile},
		{"private.certificateFile", c.Private.CertificateFile},
		{"private.keyFile", c.Private.KeyFile},
		{"private.clientCAFile", c.Private.ClientCAFile},
		{"database.dsnFile", c.Database.DSNFile},
		{"database.caFile", c.Database.CAFile},
	} {
		if !validMaterialPath(file.path) {
			return fmt.Errorf("%s requires an absolute file path", file.field)
		}
	}
	for _, keys := range []struct {
		field    string
		ring     KeyRing
		canPause bool
	}{
		{"preconditionKeys", c.PreconditionKeys, false},
		{"cursorKeys", c.CursorKeys, true},
		{"vaultDigestKeys", c.VaultDigestKeys, false},
	} {
		if len(keys.ring.Files) == 0 || (!keys.canPause && keys.ring.Active == "") {
			return fmt.Errorf("%s requires versioned key files", keys.field)
		}
		if _, found := keys.ring.Files[keys.ring.Active]; keys.ring.Active != "" && !found {
			return fmt.Errorf("%s active version has no key file", keys.field)
		}
		for id, path := range keys.ring.Files {
			if id == "" || !validMaterialPath(path) {
				return fmt.Errorf("%s requires a version and absolute path for each key file", keys.field)
			}
		}
	}
	return nil
}

// validateKubernetesProfile binds the process listeners to the Service and
// NetworkPolicy ports generated by the installation renderer.
func (c Config) validateKubernetesProfile() error {
	for _, listener := range []struct{ name, address, port string }{
		{"public", c.Public.Address, "8443"},
		{"private", c.Private.Address, "9443"},
		{"ops", c.Ops.Address, "8081"},
	} {
		if !kubernetesPodPort(listener.address, listener.port) {
			return fmt.Errorf("Kubernetes API %s must listen on all Pod addresses on port %s", listener.name, listener.port)
		}
	}
	if maintenance := c.Maintenance; maintenance != nil {
		if maintenance.PodAccess && !kubernetesPodPort(maintenance.Listen.Address, "10443") {
			return errors.New("Kubernetes API maintenance for the admin Pod must listen on port 10443")
		}
		if !maintenance.PodAccess && maintenance.Listen.Address != "127.0.0.1:10443" {
			return errors.New("Kubernetes API maintenance must listen on 127.0.0.1:10443")
		}
	}
	if c.VaultProjectionAuthority != nil && !kubernetesPodPort(c.VaultProjectionAuthority.Listen.Address, "11443") {
		return errors.New("Kubernetes API Vault projection authority must listen on all Pod addresses on port 11443")
	}
	if c.ShutdownTimeout.Value() > 25*time.Second {
		return errors.New("Kubernetes API shutdownTimeout must be at most 25s")
	}
	return nil
}

func kubernetesPodPort(address, expectedPort string) bool {
	host, port, err := net.SplitHostPort(address)
	return err == nil && port == expectedPort && (host == "" || host == "0.0.0.0" || host == "::")
}

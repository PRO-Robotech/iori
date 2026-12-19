// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"regexp"
)

const (
	ProxyInstallationObservationMode = "installation-observation"
	ProxyVaultWorkloadMode           = "openbao-workload"
	ProxyDatabaseWorkloadMode        = "openbao-database-workload"
)

var proxyListenerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ProxyListener selects a named adapter with its original private configuration.
type ProxyListener struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	ConfigFile string `json:"configFile"`
}

// SocketNames returns the serving names in the order supplied by the owner.
func (l ProxyListener) SocketNames() []string {
	switch l.Mode {
	case ProxyInstallationObservationMode:
		return []string{l.Name + "-sample", l.Name + "-readback"}
	case ProxyDatabaseWorkloadMode:
		return []string{l.Name + "-guard", l.Name + "-metadata"}
	default:
		return []string{l.Name}
	}
}

// LoadProxyListeners loads the names and file references of the installed
// adapters. Each adapter still validates its own configuration and identities.
func LoadProxyListeners(path string) ([]ProxyListener, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted proxy configuration")
	}
	defer clear(raw)
	var cfg struct {
		Version   int             `json:"version"`
		Listeners []ProxyListener `json:"listeners"`
	}
	if err := decodeStrictJSON(raw, &cfg, "proxy configuration"); err != nil {
		return nil, err
	}
	if cfg.Version != 1 || len(cfg.Listeners) == 0 {
		return nil, errors.New("proxy configuration requires version 1 and at least one listener")
	}
	names := make(map[string]bool, len(cfg.Listeners))
	files := make(map[string]bool, len(cfg.Listeners))
	var vaultWorkload, databaseWorkload bool
	for _, listener := range cfg.Listeners {
		if !proxyListenerName.MatchString(listener.Name) || listener.Mode == "" || !validMaterialPath(listener.ConfigFile) {
			return nil, errors.New("proxy listeners require a DNS label name, an adapter mode and an absolute configuration file")
		}
		if names[listener.Name] || files[listener.ConfigFile] || listener.ConfigFile == path {
			return nil, errors.New("proxy listeners require distinct names and adapter configuration files")
		}
		names[listener.Name], files[listener.ConfigFile] = true, true
		socketNames := listener.SocketNames()
		if len(socketNames) > 1 {
			for _, name := range socketNames {
				if names[name] {
					return nil, errors.New("proxy listeners require distinct names, including expanded socket names")
				}
				names[name] = true
			}
		}
		vaultWorkload = vaultWorkload || listener.Mode == ProxyVaultWorkloadMode
		databaseWorkload = databaseWorkload || listener.Mode == ProxyDatabaseWorkloadMode
	}
	if vaultWorkload && databaseWorkload {
		return nil, errors.New("proxy cannot combine openbao-workload and openbao-database-workload listeners")
	}
	return cfg.Listeners, nil
}

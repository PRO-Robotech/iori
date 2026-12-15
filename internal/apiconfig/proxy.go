// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"regexp"
)

var proxyListenerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ProxyListener selects a named adapter with its original private configuration.
type ProxyListener struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	ConfigFile string `json:"configFile"`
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
	for _, listener := range cfg.Listeners {
		if !proxyListenerName.MatchString(listener.Name) || listener.Mode == "" || !validMaterialPath(listener.ConfigFile) {
			return nil, errors.New("proxy listeners require a DNS label name, an adapter mode and an absolute configuration file")
		}
		if names[listener.Name] || files[listener.ConfigFile] || listener.ConfigFile == path {
			return nil, errors.New("proxy listeners require distinct names and adapter configuration files")
		}
		names[listener.Name], files[listener.ConfigFile] = true, true
	}
	return cfg.Listeners, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"maps"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

// CLIClientBindingFiles binds the enrolled primary and Vault OAuth clients
// from the named Kubernetes projections shared with the API init containers.
type CLIClientBindingFiles struct {
	PrimaryClientIDFile string `json:"primaryClientIdFile"`
	VaultClientIDFile   string `json:"vaultClientIdFile"`
}

func (f *CLIClientBindingFiles) bind(kaname *KanameAdmission, bindings map[string]string) (map[string]string, error) {
	if f == nil {
		return bindings, nil
	}
	if f.PrimaryClientIDFile == f.VaultClientIDFile || kaname.PortalClientID != "" {
		return nil, errors.New("enrolled CLI binding requires distinct projected files and a single Vault client source")
	}
	primary, err := readEnrolledCLIClientID(f.PrimaryClientIDFile)
	if err != nil {
		return nil, err
	}
	vault, err := readEnrolledCLIClientID(f.VaultClientIDFile)
	if err != nil {
		return nil, err
	}
	if primary == vault || kaname.ServiceAccountClients[primary] != "" || kaname.ServiceAccountClients[vault] != "" {
		return nil, errors.New("enrolled CLI binding requires separate interactive clients")
	}
	for client, target := range bindings {
		if client == primary || client == vault || target == primary || target == vault {
			return nil, errors.New("explicit client binding overlaps an enrolled CLI client")
		}
	}
	if bindings == nil {
		bindings = make(map[string]string, 1)
	} else {
		bindings = maps.Clone(bindings)
	}
	bindings[primary] = vault
	kaname.PortalClientID = vault
	return bindings, nil
}

func readEnrolledCLIClientID(path string) (string, error) {
	raw, err := readMaterial(path, 128, false)
	if err != nil || !kanameauthority.ValidInteractiveOAuthClientID(string(raw)) {
		return "", errors.New("could not read the confirmed OAuth client ID projection")
	}
	return string(raw), nil
}

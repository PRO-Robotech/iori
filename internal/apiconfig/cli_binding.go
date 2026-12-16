// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

// CLIClientBindingFiles binds the enrolled primary and Vault OAuth clients
// from the named Kubernetes projections shared with the API init containers.
type CLIClientBindingFiles struct {
	PrimaryClientIDFile string `json:"primaryClientIdFile"`
	VaultClientIDFile   string `json:"vaultClientIdFile"`
}

func (f *CLIClientBindingFiles) bind(kaname *KanameAdmission, bindings map[string]string) (map[string]string, error) {
	return f.bindWithReader(kaname, bindings, readEnrolledCLIClientID)
}

func (f *CLIClientBindingFiles) bindWithReader(kaname *KanameAdmission, bindings map[string]string,
	read func(string) (string, error),
) (map[string]string, error) {
	if f == nil {
		return bindings, nil
	}
	if f.PrimaryClientIDFile == f.VaultClientIDFile || kaname.PortalClientID != "" {
		return nil, errors.New("enrolled CLI binding requires distinct projected files and a single Vault client source")
	}
	primary, err := read(f.PrimaryClientIDFile)
	if err != nil {
		return nil, err
	}
	vault, err := read(f.VaultClientIDFile)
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

func awaitProjectedCLIClientID(ctx context.Context, mount, path string) (string, error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if !cliClientIDProjectionMissing(mount, path) {
			return readEnrolledCLIClientID(path)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return "", fmt.Errorf("wait for the confirmed OAuth client ID projection: %w", ctx.Err())
}

// An absent leaf in the installed volume can still arrive from Kubelet.
// Lstat keeps a dangling or foreign leaf from being treated as absent.
func cliClientIDProjectionMissing(mount, path string) bool {
	if !validMaterialPath(path) || filepath.Dir(path) != mount {
		return false
	}
	_, err := os.Lstat(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	generation, err := os.Readlink(filepath.Join(mount, "..data"))
	if err != nil || !projectedGeneration.MatchString(generation) {
		return false
	}
	info, err := os.Lstat(filepath.Join(mount, generation))
	return err == nil && info.IsDir()
}

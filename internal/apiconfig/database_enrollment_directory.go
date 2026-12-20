// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

type databaseEnrollmentDirectoryProfile struct {
	ClientCAFile     string `json:"clientCaFile"`
	ClientSPKISHA256 string `json:"clientSpkiSha256"`
}

func (c Config) loadDatabaseEnrollmentDirectory(projection *apiruntime.VaultProjectionAuthorityConfig) (*apiruntime.DatabaseEnrollmentDirectoryConfig, error) {
	profile := c.DatabaseEnrollmentDirectory
	if profile == nil {
		return nil, nil
	}
	if c.VaultProjectionAuthority == nil || projection == nil || projection.Listener == nil || projection.NativeWorkloads == nil ||
		!kubernetesPodPort(projection.Listener.Addr, "11443") ||
		profile.ClientCAFile == c.VaultProjectionAuthority.Listen.ClientCAFile ||
		slices.Contains(c.VaultProjectionAuthority.CallerURIs, kindidentity.DatabaseEnrollmentDirectoryClientURI) {
		return nil, errors.New("database enrollment directory requires the native API projection and separate platform client trust")
	}
	pin, err := ownerFingerprint(profile.ClientSPKISHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return nil, errors.New("database enrollment directory requires a pinned platform client SPKI")
	}
	ca, err := readMaterial(profile.ClientCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, fmt.Errorf("load database enrollment client CA: %w", err)
	}
	return &apiruntime.DatabaseEnrollmentDirectoryConfig{ClientCA: ca, ClientSPKI: pin}, nil
}

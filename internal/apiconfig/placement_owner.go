// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
)

const maxPlacementPolicySize = 512 << 10

type placementOwnerConfiguration struct {
	Version        int                `json:"version"`
	InstallationID string             `json:"installationId"`
	Listen         ControllerListener `json:"listen"`
	Timeout        Duration           `json:"timeout"`
	PolicyFile     string             `json:"policyFile"`
	PolicySHA256   string             `json:"policySha256"`
}

type placementOwnerPolicy struct {
	Version        int                                    `json:"version"`
	InstallationID string                                 `json:"installationId"`
	Profiles       []effectreadback.FixedPlacementProfile `json:"profiles"`
}

// OpenPlacementOwner loads the operator's immutable topology before returning
// the private mTLS server. Neither endpoint writes a plan or an effect.
func OpenPlacementOwner(path string, kubernetes bool) (*http.Server, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted placement owner configuration")
	}
	var cfg placementOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "placement owner configuration"); err != nil {
		return nil, err
	}
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) ||
		cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 3*time.Second {
		return nil, errors.New("invalid placement owner installation or timeout")
	}
	if kubernetes && !kubernetesPodPort(cfg.Listen.Address, "8443") {
		return nil, errors.New("Kubernetes placement owner must listen on all Pod addresses on port 8443")
	}
	data, err := readMaterial(cfg.PolicyFile, maxPlacementPolicySize, false)
	if err != nil {
		return nil, errors.New("could not read trusted placement policy")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != cfg.PolicySHA256 {
		return nil, errors.New("placement policy SHA-256 differs from the installation pin")
	}
	var policy placementOwnerPolicy
	if err := decodeStrictJSON(data, &policy, "placement policy"); err != nil {
		return nil, err
	}
	if policy.Version != 1 || policy.InstallationID != cfg.InstallationID {
		return nil, errors.New("placement policy does not match the installed authority")
	}
	handler, err := effectreadback.NewPlacementOwner(cfg.InstallationID, cfg.Timeout.Value(), policy.Profiles)
	if err != nil {
		return nil, err
	}
	server, err := ownerListener(cfg.Listen, "placement owner", cfg.Timeout.Value())
	if err != nil {
		return nil, err
	}
	server.Handler = handler
	return server, nil
}

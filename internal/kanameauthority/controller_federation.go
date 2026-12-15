// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

var federatedControllerAssertion = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// FederatedControllerMinterConfig binds an installed native OAuth client to
// the short-lived assertion from its underlying workload. FreshAssertion
// obtains a new assertion on every invocation, including after lost replies.
type FederatedControllerMinterConfig struct {
	Profile        ControllerCredentialProfile
	Issuance       ControllerEnrollmentHTTPSPeer
	TokenKeys      []ioricred.KeyConfig
	ReadTokenKey   func(path string, limit int) ([]byte, error)
	TrustExpiresAt time.Time
	MaxTokenTTL    time.Duration
	FreshAssertion func(context.Context) ([]byte, error)
}

func OpenFederatedControllerCredentialMinter(cfg FederatedControllerMinterConfig) (*ControllerCredentialMinter, error) {
	if cfg.FreshAssertion == nil {
		return nil, errControllerConfiguration
	}
	minter, err := newControllerTokenMinter(cfg.Profile, cfg.Issuance, cfg.TokenKeys, cfg.ReadTokenKey, cfg.TrustExpiresAt, cfg.MaxTokenTTL)
	if err != nil {
		return nil, err
	}
	minter.federated = cfg.FreshAssertion
	return minter, nil
}

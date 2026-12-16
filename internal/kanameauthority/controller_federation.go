// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const controllerJWKSPath = "/.well-known/kaname/jwks.json"

var federatedControllerAssertion = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// FederatedControllerMinterConfig binds an installed native OAuth client to
// the short-lived assertion from its underlying workload. FreshAssertion
// obtains a new assertion on every invocation, including after lost replies.
type FederatedControllerMinterConfig struct {
	Profile        ControllerCredentialProfile
	Issuance       ControllerEnrollmentHTTPSPeer
	JWKS           ControllerEnrollmentHTTPSPeer
	TrustExpiresAt time.Time
	MaxTokenTTL    time.Duration
	FreshAssertion func(context.Context) ([]byte, error)
}

func OpenFederatedControllerCredentialMinter(cfg FederatedControllerMinterConfig) (*ControllerCredentialMinter, error) {
	if cfg.FreshAssertion == nil || cfg.JWKS.Origin == cfg.Issuance.Origin {
		return nil, errControllerConfiguration
	}
	minter, err := newControllerTokenMinter(cfg.Profile, cfg.Issuance, cfg.TrustExpiresAt, cfg.MaxTokenTTL)
	if err != nil {
		return nil, err
	}
	jwks, err := newControllerHTTPSClient(cfg.JWKS)
	if err != nil {
		minter.Close()
		return nil, err
	}
	minter.jwks = jwks
	keySetURL := cfg.JWKS.Origin + controllerJWKSPath
	profile := controllerVerificationProfile(cfg.Profile)
	minter.verify = func(ctx context.Context, bearer string) (ioricred.Verified, error) {
		keys, err := controllerJSONRequest(ctx, jwks, http.MethodGet, keySetURL, "", nil, nil)
		if err != nil {
			return ioricred.Verified{}, err
		}
		verifier, err := ioricred.NewKanameJWKSVerifier(profile, keys)
		if err != nil {
			return ioricred.Verified{}, err
		}
		return verifier.Verify(bearer)
	}
	minter.federated = cfg.FreshAssertion
	return minter, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type assignmentControllerCredential struct {
	ReceiptFile    string               `json:"receiptFile"`
	PrivateKeyFile string               `json:"privateKeyFile"`
	Issuance       controllerHTTPSPeer  `json:"issuance"`
	TokenKeys      []ioricred.KeyConfig `json:"tokenKeys"`
	MaxTokenTTL    Duration             `json:"maxTokenTtl"`
}

func (cfg assignmentControllerIori) openCredential(installation, peerURI string) (func(context.Context) (string, error), func(), error) {
	if cfg.FederatedCredential != nil {
		return cfg.openFederatedCredential(peerURI)
	}
	enrolled := cfg.EnrolledCredential
	if enrolled == nil {
		if !validMaterialPath(cfg.BearerFile) {
			return nil, nil, errors.New("assignment controller requires an exact credential source")
		}
		return effectTokenFile(cfg.BearerFile, false), func() {}, nil
	}
	if cfg.BearerFile != "" || enrolled.ReceiptFile == enrolled.PrivateKeyFile || enrolled.PrivateKeyFile == cfg.Connection.TLS.KeyFile {
		return nil, nil, errors.New("assignment controller enrollment requires distinct credential and TLS material")
	}

	raw, err := readMaterial(enrolled.ReceiptFile, 8192, false)
	if err != nil {
		return nil, nil, errors.New("could not read the installed controller enrollment receipt")
	}
	defer clear(raw)
	receipt, err := kubeobserve.DecodeControllerEnrollmentReceipt(raw)
	if err != nil || receipt.InstallationID != installation || receipt.Profile.Issuer != enrolled.Issuance.Origin ||
		receipt.Profile.AccountID != cfg.AccountID || receipt.Profile.ServiceAccountID != cfg.ControllerID ||
		receipt.Profile.PeerURI != peerURI || receipt.Profile.Audience != cfg.PrivateAudience {
		return nil, nil, errors.New("controller enrollment receipt does not match the installed controller, peer or issuer")
	}
	pin, err := ownerFingerprint(receipt.SPKISHA256)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := enrolled.Issuance.load()
	if err != nil {
		return nil, nil, err
	}
	key, err := readMaterial(enrolled.PrivateKeyFile, 4096, true)
	if err != nil {
		return nil, nil, errors.New("could not read the enrolled controller private key")
	}
	defer clear(key)
	maxTTL := enrolled.MaxTokenTTL.Value()
	minter, err := kanameauthority.OpenControllerCredentialMinter(kanameauthority.ControllerCredentialMinterConfig{
		Profile: receipt.Profile, Issuance: issuer, TokenKeys: enrolled.TokenKeys, PrivateKey: key, KeySPKI: pin,
		KeyExpiresAt: receipt.KeyExpiresAt, MaxTokenTTL: maxTTL,
		ReadTokenKey: func(path string, limit int) ([]byte, error) { return readMaterial(path, limit, false) },
	})
	if err != nil {
		return nil, nil, err
	}
	return reuseControllerAccessToken(minter.Mint, min(3*time.Second, maxTTL/4)), minter.Close, nil
}

// reuseControllerAccessToken serializes refresh across the read and report
// transports. Waiters can cancel while the current native exchange is running.
func reuseControllerAccessToken(mint func(context.Context) (kanameauthority.ControllerAccessToken, error),
	refreshBefore time.Duration,
) func(context.Context) (string, error) {
	gate := make(chan struct{}, 1)
	var current kanameauthority.ControllerAccessToken
	return func(ctx context.Context) (string, error) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case gate <- struct{}{}:
		}
		defer func() { <-gate }()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if current.Bearer != "" && current.ExpiresAt.After(time.Now().Add(refreshBefore)) {
			return current.Bearer, nil
		}
		current = kanameauthority.ControllerAccessToken{}
		token, err := mint(ctx)
		if err != nil {
			return "", err
		}
		if ctx.Err() != nil || token.Bearer == "" || !token.ExpiresAt.After(time.Now()) {
			return "", errors.New("renewed controller access token is unavailable")
		}
		current = token
		return token.Bearer, nil
	}
}

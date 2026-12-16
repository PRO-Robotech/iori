// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type assignmentControllerFederation struct {
	ClientID       string                 `json:"clientId"`
	TrustExpiresAt string                 `json:"trustExpiresAt"`
	Issuance       controllerHTTPSPeer    `json:"issuance"`
	JWKS           controllerHTTPSPeer    `json:"jwks"`
	MaxTokenTTL    Duration               `json:"maxTokenTtl"`
	Kubernetes     controllerTokenRequest `json:"kubernetes"`
}

type controllerTokenRequest struct {
	Origin         string   `json:"origin"`
	Issuer         string   `json:"issuer"`
	ServiceAccount string   `json:"serviceAccount"`
	CAFile         string   `json:"caFile"`
	TokenFile      string   `json:"tokenFile"`
	Timeout        Duration `json:"timeout"`

	apiCredential kubeobserve.CredentialProvider
}

func (cfg assignmentControllerIori) openFederatedCredential(peerURI string) (func(context.Context) (string, error), func(), error) {
	federation := cfg.FederatedCredential
	if cfg.BearerFile != "" || cfg.EnrolledCredential != nil {
		return nil, nil, errors.New("configure only the federated controller credential")
	}
	expires, err := time.Parse(time.RFC3339, federation.TrustExpiresAt)
	if err != nil {
		return nil, nil, errors.New("federated controller trust expiry must be an RFC3339 time")
	}
	issuer, err := federation.Issuance.load()
	if err != nil {
		return nil, nil, err
	}
	jwks, err := federation.JWKS.load()
	if err != nil {
		return nil, nil, fmt.Errorf("load federated controller JWKS trust: %w", err)
	}
	kube := federation.Kubernetes
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, nil, err
	}
	credential := kube.apiCredential
	if credential == nil {
		credential, err = WALGenesisTokenFile(kube.TokenFile)
		if err != nil {
			return nil, nil, err
		}
	}
	assertions, err := kubeobserve.NewControllerTokenIssuer(kubeobserve.ControllerTokenRequestConfig{
		Config: kubeobserve.Config{Origin: kube.Origin, RootCAs: roots, Namespace: os.Getenv("IORI_CONTROLLER_POD_NAMESPACE"),
			Timeout: kube.Timeout.Value(), Credentials: credential},
		ServiceAccount: kube.ServiceAccount, PodName: os.Getenv("IORI_CONTROLLER_POD_NAME"),
		PodUID: os.Getenv("IORI_CONTROLLER_POD_UID"), Issuer: kube.Issuer, Audience: issuer.Origin,
	})
	if err != nil {
		return nil, nil, err
	}
	maxTTL := federation.MaxTokenTTL.Value()
	minter, err := kanameauthority.OpenFederatedControllerCredentialMinter(kanameauthority.FederatedControllerMinterConfig{
		Profile: kanameauthority.ControllerCredentialProfile{
			Issuer: issuer.Origin, Audience: cfg.PrivateAudience, ServiceAccountID: cfg.ControllerID,
			AccountID: cfg.AccountID, PeerURI: peerURI, ClientID: federation.ClientID,
		},
		Issuance: issuer, JWKS: jwks, MaxTokenTTL: maxTTL, TrustExpiresAt: expires,
		FreshAssertion: assertions.Issue,
	})
	if err != nil {
		assertions.Close()
		return nil, nil, err
	}
	return reuseControllerAccessToken(minter.Mint, min(3*time.Second, maxTTL/4)), func() {
		minter.Close()
		assertions.Close()
	}, nil
}

func (cfg assignmentControllerIori) hasNativeCredential() bool {
	return (cfg.EnrolledCredential != nil) != (cfg.FederatedCredential != nil)
}

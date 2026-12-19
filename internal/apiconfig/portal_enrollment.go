// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

type portalEnrollmentOpenBaoConfig struct {
	Purpose     platformsecrets.OAuthEnrollmentPurpose `json:"purpose"`
	Mode        string                                 `json:"mode"`
	AgentSocket string                                 `json:"agentSocket"`
}

type portalEnrollmentConfig struct {
	Version           int                            `json:"version"`
	InstallationID    string                         `json:"installationId"`
	ClientName        string                         `json:"clientName"`
	PortalOrigin      string                         `json:"portalOrigin"`
	Issuer            string                         `json:"issuer"`
	Audience          string                         `json:"audience"`
	SelectAudience    bool                           `json:"selectAudience,omitempty"`
	ProjectedIDFile   string                         `json:"projectedClientIdFile,omitempty"`
	BootstrapAudience string                         `json:"bootstrapAudience"`
	IdentityURL       string                         `json:"identityUrl"`
	IdentityCAFile    string                         `json:"identityCaFile"`
	Mint              KanameScopedPeer               `json:"mint"`
	Edge              KanameScopedPeer               `json:"edge"`
	OpenBao           *portalEnrollmentOpenBaoConfig `json:"openBao,omitempty"`
	Kubernetes        struct {
		Origin    string `json:"origin"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
		Namespace string `json:"namespace"`
		Secret    string `json:"secret,omitempty"`
		Receipt   string `json:"receipt,omitempty"`
		Release   string `json:"release,omitempty"`
	} `json:"kubernetes"`
}

// EnrollPortalClient installs or verifies one confidential OAuth client. The
// version-two installation uses a dedicated OpenBao Agent and publishes only
// a public, sealed ConfigMap receipt. Version one accepts the legacy delivery
// configuration for the standalone portal.
func EnrollPortalClient(ctx context.Context, path, receiptFile string) error {
	if receiptFile != "" && !validMaterialPath(receiptFile) {
		return errors.New("portal enrollment requires an absolute receipt file path")
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return errors.New("could not read trusted portal enrollment configuration")
	}
	defer clear(raw)
	var cfg portalEnrollmentConfig
	if err := decodeStrictJSON(raw, &cfg, "portal enrollment configuration"); err != nil {
		return err
	}
	if (cfg.Version != 1 && cfg.Version != 2) || !exactHTTPSOrigin(cfg.PortalOrigin) || !exactHTTPSOrigin(cfg.Issuer) {
		return errors.New("portal enrollment requires a supported version and exact HTTPS origins")
	}
	if cfg.Version == 1 && (cfg.OpenBao != nil || cfg.Kubernetes.Receipt != "") ||
		cfg.Version == 2 && (cfg.OpenBao == nil || cfg.Kubernetes.Secret != "" || cfg.Kubernetes.Receipt == "") {
		return errors.New("portal enrollment delivery settings do not match the configured version")
	}
	if cfg.ProjectedIDFile != "" && (receiptFile == "" || cfg.ProjectedIDFile == receiptFile || !validMaterialPath(cfg.ProjectedIDFile)) {
		return errors.New("portal projection requires separate confirmed receipt and projected client ID paths")
	}
	kubeRoots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return errors.New("cannot load the Kubernetes delivery CA")
	}
	token, err := WALGenesisTokenFile(cfg.Kubernetes.TokenFile)
	if err != nil {
		return err
	}
	delivery := kubeobserve.PortalEnrollmentConfig{
		KubernetesOrigin: cfg.Kubernetes.Origin, RootCAs: kubeRoots, Credential: token, RequestTimeout: 10 * time.Second,
		Namespace: cfg.Kubernetes.Namespace, SecretName: cfg.Kubernetes.Secret, ReleaseName: cfg.Kubernetes.Release,
		InstallationID: cfg.InstallationID, ClientName: cfg.ClientName, Issuer: cfg.Issuer, Audience: cfg.Audience, PortalOrigin: cfg.PortalOrigin,
	}
	var clientID string
	if cfg.Version == 2 {
		clientID, err = cfg.enrollOpenBao(ctx, delivery)
	} else {
		if receiptFile != "" {
			clientID, err = kubeobserve.ReadPortalEnrollmentClientID(ctx, delivery)
		}
		if err == nil && clientID == "" {
			clientID, err = cfg.enroll(ctx, delivery)
		}
	}
	if err != nil {
		return err
	}
	if cfg.ProjectedIDFile != "" {
		if err := awaitPortalEnrollmentProjection(ctx, cfg.ProjectedIDFile, clientID); err != nil {
			return err
		}
	}
	if receiptFile != "" && os.WriteFile(receiptFile, []byte(clientID), 0o600) != nil {
		return errors.New("could not retain the confirmed portal client ID for readiness")
	}
	return nil
}

func awaitPortalEnrollmentProjection(ctx context.Context, path, clientID string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		projected, err := readEnrolledCLIClientID(path)
		if err == nil {
			if projected != clientID {
				return errors.New("the OAuth client projection differs from the confirmed registration")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("confirmed OAuth client ID did not reach its Kubernetes projection")
		case <-ticker.C:
		}
	}
}

func (cfg portalEnrollmentConfig) enroll(ctx context.Context, delivery kubeobserve.PortalEnrollmentConfig) (string, error) {
	registrar, closeRegistrar, err := cfg.openRegistrar()
	if err != nil {
		return "", err
	}
	defer closeRegistrar()
	return kubeobserve.EnrollPortalClient(ctx, delivery, registrar)
}

func (cfg portalEnrollmentConfig) enrollOpenBao(ctx context.Context, delivery kubeobserve.PortalEnrollmentConfig) (string, error) {
	var mode platformsecrets.Mode
	switch cfg.OpenBao.Mode {
	case "install":
		mode = platformsecrets.ModeBootstrap
	case "verify":
		mode = platformsecrets.ModeVerify
	default:
		return "", kubeobserve.PortalEnrollmentConfiguration
	}
	store, err := platformsecrets.OpenOAuthEnrollmentStore(cfg.OpenBao.Purpose, cfg.OpenBao.AgentSocket)
	if err != nil {
		return "", kubeobserve.PortalEnrollmentOpenBaoAccess
	}
	defer store.Close()
	if err := store.AwaitReady(ctx); err != nil {
		return "", portalOpenBaoAccessFailure{reason: platformsecrets.OAuthAgentReadinessReasonOf(err)}
	}
	return kubeobserve.EnsureOpenBaoPortalClient(ctx, kubeobserve.OpenBaoPortalEnrollmentConfig{
		PortalEnrollmentConfig: delivery, ReceiptName: cfg.Kubernetes.Receipt, Purpose: cfg.OpenBao.Purpose, Mode: mode,
	}, store, cfg.preparePortalClient)
}

type portalOpenBaoAccessFailure struct {
	reason platformsecrets.OAuthAgentReadinessReason
}

func (failure portalOpenBaoAccessFailure) Error() string {
	phase := kubeobserve.PortalEnrollmentOpenBaoAccess.Error()
	if code := failure.reason.Code(); code != "" {
		return phase + " (Agent readiness: " + code + ")"
	}
	return phase
}

func (portalOpenBaoAccessFailure) Unwrap() error { return kubeobserve.PortalEnrollmentOpenBaoAccess }

func (cfg portalEnrollmentConfig) preparePortalClient(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
	registrar, closeRegistrar, err := cfg.openRegistrar()
	if err != nil {
		return nil, nil, err
	}
	create, finish, err := registrar.PrepareCreate(ctx, spec)
	if err != nil {
		closeRegistrar()
		return nil, nil, err
	}
	return create, func() {
		finish()
		closeRegistrar()
	}, nil
}

func (cfg portalEnrollmentConfig) openRegistrar() (*kanameauthority.InteractiveClientProvisioner, func(), error) {
	mint, _, _, err := cfg.Mint.load()
	if err != nil {
		return nil, nil, errors.New("cannot load the Kaname enrollment mint peer")
	}
	edge, _, _, err := cfg.Edge.load()
	if err != nil {
		return nil, nil, errors.New("cannot load the Kaname enrollment edge peer")
	}
	identityRoots, err := LoadRoots(cfg.IdentityCAFile)
	if err != nil {
		return nil, nil, errors.New("cannot load the Kaname enrollment identity CA")
	}
	registrar, err := kanameauthority.OpenInteractiveClient(kanameauthority.InteractiveClientConfig{
		Mint: mint, Edge: edge, EdgeNamespace: cfg.Kubernetes.Namespace,
		IdentityURL: cfg.IdentityURL, Issuer: cfg.Issuer, BootstrapAudience: cfg.BootstrapAudience,
		IdentityTLS: &tls.Config{RootCAs: identityRoots, MinVersion: tls.VersionTLS12}, SelectAudience: cfg.SelectAudience,
	})
	if err != nil {
		return nil, nil, errors.New("cannot open the configured Kaname enrollment peers")
	}
	return registrar, func() { _ = registrar.Close() }, nil
}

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
)

type portalEnrollmentConfig struct {
	Version           int              `json:"version"`
	InstallationID    string           `json:"installationId"`
	ClientName        string           `json:"clientName"`
	PortalOrigin      string           `json:"portalOrigin"`
	Issuer            string           `json:"issuer"`
	Audience          string           `json:"audience"`
	SelectAudience    bool             `json:"selectAudience,omitempty"`
	ProjectedIDFile   string           `json:"projectedClientIdFile,omitempty"`
	BootstrapAudience string           `json:"bootstrapAudience"`
	IdentityURL       string           `json:"identityUrl"`
	IdentityCAFile    string           `json:"identityCaFile"`
	Mint              KanameScopedPeer `json:"mint"`
	Edge              KanameScopedPeer `json:"edge"`
	Kubernetes        struct {
		Origin    string `json:"origin"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
		Namespace string `json:"namespace"`
		Secret    string `json:"secret"`
		Release   string `json:"release,omitempty"`
	} `json:"kubernetes"`
}

// EnrollPortalClient installs one confidential OAuth client using only the
// configured Kaname bootstrap peers and the named Kubernetes delivery Secret.
// The Deployment init container can resume from its sealed delivery receipt.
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
	if cfg.Version != 1 || !exactHTTPSOrigin(cfg.PortalOrigin) || !exactHTTPSOrigin(cfg.Issuer) {
		return errors.New("portal enrollment requires version 1 and exact HTTPS origins")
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
	if receiptFile != "" {
		clientID, err = kubeobserve.ReadPortalEnrollmentClientID(ctx, delivery)
		if err != nil {
			return err
		}
	}
	if clientID == "" {
		clientID, err = cfg.enroll(ctx, delivery)
		if err != nil {
			return err
		}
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
	mint, _, _, err := cfg.Mint.load()
	if err != nil {
		return "", errors.New("cannot load the Kaname enrollment mint peer")
	}
	edge, _, _, err := cfg.Edge.load()
	if err != nil {
		return "", errors.New("cannot load the Kaname enrollment edge peer")
	}
	identityRoots, err := LoadRoots(cfg.IdentityCAFile)
	if err != nil {
		return "", errors.New("cannot load the Kaname enrollment identity CA")
	}
	registrar, err := kanameauthority.OpenInteractiveClient(kanameauthority.InteractiveClientConfig{
		Mint: mint, Edge: edge, EdgeNamespace: cfg.Kubernetes.Namespace,
		IdentityURL: cfg.IdentityURL, Issuer: cfg.Issuer, BootstrapAudience: cfg.BootstrapAudience,
		IdentityTLS: &tls.Config{RootCAs: identityRoots, MinVersion: tls.VersionTLS12}, SelectAudience: cfg.SelectAudience,
	})
	if err != nil {
		return "", errors.New("cannot open the configured Kaname enrollment peers")
	}
	defer registrar.Close()
	return kubeobserve.EnrollPortalClient(ctx, delivery, registrar)
}

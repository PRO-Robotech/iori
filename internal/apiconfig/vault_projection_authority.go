// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// VaultProjectionAuthorityConfig declares the Iori reader used by the external
// projector identities and explicitly installed Account and Project scopes.
type VaultProjectionAuthorityConfig struct {
	Listen               ControllerListener                         `json:"listen"`
	CallerURIs           []string                                   `json:"callerUris"`
	Projects             []vaultgrant.RoleProject                   `json:"projects"`
	Timeout              Duration                                   `json:"timeout"`
	Kaname               KanameScopedPeer                           `json:"kaname"`
	ReconcilerURIs       []string                                   `json:"reconcilerUris,omitempty"`
	PendingEnrollments   []vaultgrant.ProjectionIntentEnrollment    `json:"pendingEnrollments,omitempty"`
	PublishedEnrollments []vaultgrant.PublishedProjectionEnrollment `json:"publishedEnrollments,omitempty"`
	ProjectEnrollments   []vaultgrant.ProjectProjectionEnrollment   `json:"projectEnrollments"`
	WorkloadEnrollments  []vaultgrant.RuntimeBindingEnrollment      `json:"workloadEnrollments,omitempty"`
}

func (c Config) loadVaultProjectionAuthority(loaded apiruntime.Config) (*apiruntime.VaultProjectionAuthorityConfig, kanameauthority.Peer, error) {
	profile := c.VaultProjectionAuthority
	if profile == nil {
		return nil, kanameauthority.Peer{}, nil
	}
	if loaded.Vault.Protected == nil || loaded.Vault.Transport.AuthMode != vaultkv.AuthProtectedOAuth ||
		profile.Timeout.Value() <= 0 || profile.Timeout.Value() > vaultkv.MaxOperationTime ||
		len(profile.CallerURIs) == 0 || profile.Projects == nil {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires protected Vault OAuth, pinned projectors, explicit projects and timeout up to 3s")
	}
	address := profile.Listen.Address
	if address == loaded.Listeners.PublicAddress || address == loaded.Listeners.PrivateAddress || address == loaded.Listeners.OpsAddress ||
		(loaded.Maintenance != nil && loaded.Maintenance.Listener != nil && address == loaded.Maintenance.Listener.Addr) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires a separate listener address")
	}
	listener, err := ownerListener(profile.Listen, "Vault projection authority", profile.Timeout.Value())
	if err != nil {
		return nil, kanameauthority.Peer{}, err
	}
	listener.TLSConfig.MinVersion = tls.VersionTLS13
	leaf := listener.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority server requires an exact SPIFFE identity")
	}
	uri := leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesPeerURI(leaf, uri) || slices.Contains(profile.CallerURIs, uri) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires separate server and projector identities")
	}
	otherServers := []tls.Certificate{loaded.Listeners.PublicCertificate, loaded.Listeners.PrivateCertificate}
	if loaded.Maintenance != nil && loaded.Maintenance.Listener != nil && loaded.Maintenance.Listener.TLSConfig != nil {
		otherServers = append(otherServers, loaded.Maintenance.Listener.TLSConfig.Certificates...)
	}
	if reusesKanameIdentity(otherServers, leaf, uri) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires a separate server identity")
	}
	peer, effectLeaf, effectURI, err := profile.Kaname.load()
	if err != nil {
		return nil, kanameauthority.Peer{}, fmt.Errorf("load Vault projection IAM TLS: %w", err)
	}
	if slices.Contains(profile.CallerURIs, effectURI) || reusesKanameIdentity(listener.TLSConfig.Certificates, effectLeaf, effectURI) ||
		reusesKanameIdentity(otherServers, effectLeaf, effectURI) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection IAM requires a separate client identity")
	}
	for _, trust := range []*tls.Config{
		loaded.PublicKaname.TLSConfig, loaded.PublicKaname.RevocationTLSConfig,
		loaded.PrivateKaname.TLSConfig, loaded.PrivateKaname.RevocationTLSConfig,
		loaded.Vault.Protected.Admission.TLSConfig, loaded.Vault.Protected.Admission.RevocationTLSConfig,
	} {
		if trust != nil && reusesKanameIdentity(trust.Certificates, effectLeaf, effectURI) {
			return nil, kanameauthority.Peer{}, errors.New("Vault projection IAM identity must be separate from OAuth admission")
		}
	}
	return &apiruntime.VaultProjectionAuthorityConfig{Listener: listener, Handler: vaultgrant.ProjectionAuthorityHandlerConfig{
		CallerURIs: profile.CallerURIs, Projects: profile.Projects, Timeout: profile.Timeout.Value(),
		ReconcilerURIs: profile.ReconcilerURIs, PendingEnrollments: profile.PendingEnrollments,
		PublishedEnrollments: profile.PublishedEnrollments, ProjectEnrollments: profile.ProjectEnrollments,
		WorkloadEnrollments: profile.WorkloadEnrollments,
	}}, peer, nil
}

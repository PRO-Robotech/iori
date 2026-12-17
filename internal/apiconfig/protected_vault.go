// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
)

func (c Config) loadProtectedVaultAuthorities(loaded apiruntime.Config, effectTLS *tls.Config) (*vaultgrant.ProtectedProjectionOwner, *vaultpath.Client, error) {
	v := c.Platform.Vault
	projectionTrust, err := v.RoleOwner.load()
	if err != nil {
		return nil, nil, fmt.Errorf("load Vault projection owner TLS: %w", err)
	}
	dispatchTrust, err := v.Protected.Route.load()
	if err != nil {
		return nil, nil, fmt.Errorf("load protected Vault route TLS: %w", err)
	}
	projectionLeaf, dispatchLeaf := projectionTrust.ClientCertificate.Leaf, dispatchTrust.ClientCertificate.Leaf
	shared := v.Caller == installationAPIProxyURI &&
		installedProxyEndpoint(projectionTrust.Origin, projectionTrust.PeerURI, installationProxyPolicyOrigin) &&
		installedProxyEndpoint(dispatchTrust.Origin, dispatchTrust.PeerURI, installationProxyDispatchOrigin) &&
		sameComponentTransport(projectionTrust, dispatchTrust)
	if projectionLeaf == nil || dispatchLeaf == nil || len(projectionLeaf.URIs) != 1 || len(dispatchLeaf.URIs) != 1 ||
		!ownerhttp.MatchesPeerURI(projectionLeaf, v.Caller) ||
		(!shared && (projectionTrust.PeerURI == dispatchTrust.PeerURI ||
			reusesKanameIdentity([]tls.Certificate{dispatchTrust.ClientCertificate}, projectionLeaf, v.Caller))) {
		return nil, nil, errors.New("protected Vault requires distinct pinned identities for projection and dispatch")
	}
	dispatchURI := dispatchLeaf.URIs[0].String()
	if effectTLS != nil && (reusesKanameIdentity(effectTLS.Certificates, projectionLeaf, v.Caller) ||
		reusesKanameIdentity(effectTLS.Certificates, dispatchLeaf, dispatchURI)) {
		return nil, nil, errors.New("Vault projection IAM identity must be separate from projection and dispatch")
	}
	for _, admission := range []*tls.Config{
		loaded.PublicKaname.TLSConfig, loaded.PublicKaname.RevocationTLSConfig,
		loaded.PrivateKaname.TLSConfig, loaded.PrivateKaname.RevocationTLSConfig,
		loaded.Vault.Protected.Admission.TLSConfig, loaded.Vault.Protected.Admission.RevocationTLSConfig,
	} {
		if admission != nil && (reusesKanameIdentity(admission.Certificates, projectionLeaf, v.Caller) ||
			reusesKanameIdentity(admission.Certificates, dispatchLeaf, dispatchURI)) {
			return nil, nil, errors.New("protected Vault owner certificates require identities separate from Kaname admission")
		}
	}
	projectionTrust.MinTLSVersion = tls.VersionTLS13
	projection, err := vaultgrant.NewProtectedProjectionOwner(c.InstallationID, v.Caller, v.ProfileDigest,
		v.Protected.ProjectionAudience, loaded.Vault.RoleKey, projectionTrust)
	if err != nil {
		return nil, nil, err
	}
	if dispatchTrust.Timeout == 0 {
		dispatchTrust.Timeout = loaded.Vault.Transport.Timeout
	}
	route, err := vaultpath.NewClient(vaultpath.ClientConfig{
		Endpoint: loaded.Vault.Transport.Endpoint, Origin: dispatchTrust.Origin,
		PeerURI: dispatchTrust.PeerURI, ClientCertificate: dispatchTrust.ClientCertificate,
		RootCAs: dispatchTrust.RootCAs, Timeout: dispatchTrust.Timeout,
	})
	return projection, route, err
}

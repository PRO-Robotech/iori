// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func (c vaultProjectionOwnerConfig) validACLTransport() bool {
	a := c.ACL
	if a == nil || c.Proof != nil || c.Database != (Database{}) || c.WAL != (WALConfig{}) || c.DatabaseOwner != nil ||
		c.DatabasePreparationOwner != nil || len(c.Vault.DatabaseKVMounts) != 0 || c.Vault.OpenBaoKubernetesAuth == nil ||
		c.Vault.OpenBaoCertificateAuth != nil || c.NativeWorkloads == nil || c.NativeWorkloads.Fence != (ReadOwner{}) ||
		len(c.Workloads) != 0 || a.Connection != (ReadOwner{}) || a.PrivateAudience != vaultprojection.ACLOrigin ||
		a.BearerFile != "" || a.EnrolledCredential != nil || a.FederatedCredential == nil || c.Runtime == nil || *c.Runtime != c.Authority ||
		c.Authority != (ReadOwner{Origin: vaultprojection.ACLOrigin, PeerURI: vaultprojection.ACLServer, TLS: MTLS{CAFile: "/run/iori/vault-projection-reconcile/backend-servers-ca.crt"}}) {
		return false
	}
	k := a.FederatedCredential.Kubernetes
	return k.ServiceAccount == "iori-vault-projection-reconcile" && k.CAFile == "/var/run/iori/kubernetes/ca.crt" &&
		k.TokenFile == "/var/run/iori/kubernetes/token" && a.FederatedCredential.Issuance.Origin == "https://kaname.prt-kaname.svc.cluster.local:9096" &&
		a.FederatedCredential.JWKS.Origin == "https://kaname-internal.prt-kaname.svc.cluster.local:9097"
}

func (c vaultProjectionOwnerConfig) openACLTransport() (ownerhttp.Config, func(), error) {
	if !c.validACLTransport() {
		return ownerhttp.Config{}, nil, errors.New("ACL requires federated Iori API access and OpenBao Kubernetes auth without database, proxy or client key material")
	}
	roots, err := LoadRoots(c.Authority.TLS.CAFile)
	if err != nil {
		return ownerhttp.Config{}, nil, err
	}
	credential, closeCredential, err := c.ACL.openFederatedCredential(vaultprojection.ACLCaller)
	if err != nil {
		return ownerhttp.Config{}, nil, err
	}
	return ownerhttp.Config{Origin: c.Authority.Origin, PeerURI: c.Authority.PeerURI, RootCAs: roots, MinTLSVersion: tls.VersionTLS13, Timeout: c.Timeout.Value(),
		Federation: &ownerhttp.Federation{Audience: c.ACL.PrivateAudience, ServerURI: c.Authority.PeerURI, Credential: credential,
			Permits: func(path string) bool {
				return vaultgrant.FederatedProjectionPath(path) || vaultprojection.ControlPath(path)
			}}}, closeCredential, nil
}

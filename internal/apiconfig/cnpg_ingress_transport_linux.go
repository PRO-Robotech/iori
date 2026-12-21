//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func (w *loadedAssignmentInstallationWorkload) openCNPGIngressTransport(cfg assignmentControllerConfig,
	checks *databaseInstallationChecks,
) (ownerhttp.Config, *cnpgNetworkKubernetes, error) {
	var empty ownerhttp.Config
	if cfg.DatabaseOrderRuntime == nil {
		return empty, nil, nil
	}
	if w == nil || w.embedded == nil || w.databaseNative == nil || w.databaseNative.cnpg == nil ||
		w.databaseNative.admission == nil || checks == nil || w.config.DatabaseOrderRegistry == nil || w.effectCredential == nil {
		return empty, nil, dborderowner.ErrInvalid
	}

	// The admission client already binds the controller's provisioner to the
	// metadata listener's CA, URI and serving key.
	native := w.databaseNative
	proxy := native.admission.peer
	if proxy.Origin != installationProxyDatabaseOrigin || proxy.PeerURI != installationProxyServerURI ||
		proxy.PeerSPKISHA256 == ([sha256.Size]byte{}) || proxy.RootCAs == nil ||
		!ownerhttp.MatchesPeerURI(proxy.ClientCertificate.Leaf, installationControllerProxyURI) {
		return empty, nil, dborderowner.ErrDenied
	}
	proxy.MinTLSVersion = tls.VersionTLS13
	proxy.Timeout = workloaddelivery.MaxPrepareDuration
	proxy.ReadClientCertificate = currentAdmissionClientCertificate(native.profile.Admission.Owner.TLS)

	kube := w.embedded.effect.Kubernetes
	profile := native.cnpg.file.Kubernetes
	namespaceUID := w.config.DatabaseOrderRegistry.InfraNamespaceUID
	if !profile.ManagedQualification || profile.Namespace != databaseInfrastructureNamespace ||
		!jwsv1.ValidJTI(namespaceUID) || namespaceUID != profile.NamespaceUID ||
		kube.Origin != profile.Origin || kube.CAFile != profile.CAFile || kube.TokenFile != databaseControllerMount+"effect-token" ||
		profile.Timeout.Value() <= 0 {
		return empty, nil, dborderowner.ErrDenied
	}
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return empty, nil, err
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(kube.CAFile, roots, native.cnpg.serverPin)
	if err != nil {
		return empty, nil, err
	}
	return proxy, &cnpgNetworkKubernetes{
		namespaceUID: namespaceUID,
		origin:       kube.Origin,
		timeout:      profile.Timeout.Value(),
		credentials: func(ctx context.Context) (string, error) {
			_, token, err := w.assignmentDatabaseWriterActor(ctx)
			return token, err
		},
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

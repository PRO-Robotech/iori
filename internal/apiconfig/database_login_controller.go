// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"os"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// The API Pod projects the general Kubernetes credential and the dedicated
// OpenBao JWT into this container only. No private key is relayed to the API.
func newDatabaseLoginController(scope workloadFactScope, component, mount string) (*databaseLoginController, error) {
	pod, uid := os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID")
	if !scope.valid() || !spec.ValidComponentID(component) || (mount != cnpgKindFenceMount && mount != observationMount) ||
		pod == "" || uid == "" {
		return nil, dborderowner.ErrInvalid
	}
	cfg := kindidentity.BaoDatabaseDataCertificateSourceConfig{KubernetesCAFile: mount + "kube-ca.crt",
		KubernetesTokenFile: mount + "token", PodName: pod, PodUID: uid}
	return &databaseLoginController{scope: scope, component: component, metadata: issueMetadataWithControllerIdentity,
		login: func(ctx context.Context, q databaseLoginRequest) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
			return loginWithControllerIdentity(ctx, cfg, q)
		}}, nil
}

func loginWithControllerIdentity(ctx context.Context, identity kindidentity.BaoDatabaseDataCertificateSourceConfig,
	q databaseLoginRequest,
) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
	var none dborderowner.OpenBaoDatabaseDataLoginResult
	key, err := loadD5LeasePublicKey(infrastructureInput + "lease-public.ed25519")
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	roots, err := LoadRoots(infrastructureInput + "openbao-serving-ca.crt")
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	p := q.Signed.Lease.Request.Pin
	probes, err := kindidentity.NewBaoDatabaseDataProbeCredentials(kindidentity.BaoDatabaseDataProbeCredentialsConfig{
		Scope: p.Scope, Vault: p.Vault, RootCAs: roots, ServerSPKISHA256: p.ServerSPKISHA256, ProjectedTokenPath: infrastructureInput + "data-probe-token",
		VaultPathPrefix: databaseLoginPrefix})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer probes.Close()
	config := dborderowner.OpenBaoDatabaseDataIssuerConfig{Scope: p.Scope, Vault: p.Vault, VaultPathPrefix: databaseLoginPrefix,
		RootCAs: roots, ServerSPKISHA256: p.ServerSPKISHA256, Timeout: vaultkv.MaxOperationTime,
		LeasePublicKey: key, ReadCredential: probes.ReadCredential}
	if p.Enrollment.Kubernetes != (dborderowner.OpenBaoDatabaseDataKubernetesIdentity{}) {
		source, close, err := kindidentity.OpenBaoDatabaseDataTokenSource(identity.KubernetesCAFile, identity.KubernetesTokenFile,
			identity.PodName, identity.PodUID)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		defer close()
		config.KubernetesJWT = source
	} else {
		identity.Anchors = make(map[string]string, 2)
		for name, file := range map[string]string{"root.crt": "openbao-root.crt", "d5-binding-client.ca.crt": "openbao-data-client-ca.crt"} {
			raw, err := readMaterial(infrastructureInput+file, maxCertificateSize, false)
			if err != nil {
				return none, dborderowner.ErrUnavailable
			}
			identity.Anchors[name] = string(raw)
		}
		certs, err := kindidentity.NewBaoDatabaseDataCertificateSource(identity)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		defer certs.Close()
		config.LoadCertificate = certs.LoadCertificate
	}
	return dborderowner.LoginOpenBaoDatabaseData(ctx, config, q.Access, q.Signed)
}

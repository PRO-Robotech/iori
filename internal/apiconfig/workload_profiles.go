// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

type workloadProfileAuthority struct {
	TargetID   string                   `json:"targetId"`
	ClusterID  string                   `json:"clusterId"`
	PlanOwner  ReadOwner                `json:"planOwner"`
	Kubernetes workloadKubernetesReader `json:"kubernetes"`
	Vault      workloadVaultReader      `json:"vault"`
}

type workloadKubernetesReader struct {
	Origin        string `json:"origin"`
	CAFile        string `json:"caFile"`
	ReadTokenFile string `json:"readTokenFile"`
}

type workloadVaultReader struct {
	Origin          string   `json:"origin"`
	Namespace       string   `json:"namespace"`
	KubernetesMount string   `json:"kubernetesMount"`
	KVMounts        []string `json:"kvMounts"`
	CAFile          string   `json:"caFile"`
	ReadTokenFile   string   `json:"readTokenFile"`
}

func (cfg workloadReadbackConfiguration) loadProfileAuthorities(budget time.Duration) (map[string]effectreadback.WorkloadProfileReader, func(), error) {
	readers := make(map[string]effectreadback.WorkloadProfileReader, len(cfg.ProfileAuthorities))
	var closes []func()
	closeReaders := func() {
		for _, closeReader := range closes {
			closeReader()
		}
	}
	for _, entry := range cfg.ProfileAuthorities {
		if readers[entry.TargetID] != nil {
			closeReaders()
			return nil, nil, errors.New("duplicate workload profile target")
		}
		reader, closeReader, err := entry.load(cfg.InstallationID, cfg.Reader.CallerURI, cfg.Publisher.CallerURI, budget)
		if err != nil {
			closeReaders()
			return nil, nil, err
		}
		readers[entry.TargetID] = reader
		closes = append(closes, closeReader)
	}
	return readers, closeReaders, nil
}

func (entry workloadProfileAuthority) load(installation, statusPeer, publisherPeer string, budget time.Duration) (effectreadback.WorkloadProfileReader, func(), error) {
	planTLS, err := entry.PlanOwner.TLS.Load()
	if err != nil {
		return nil, nil, errors.New("cannot load workload profile plan reader TLS")
	}
	certificate := planTLS.Certificates[0]
	if certificate.Leaf == nil || len(certificate.Leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(entry.PlanOwner.PeerURI) ||
		!ownerhttp.MatchesPeerURI(certificate.Leaf, certificate.Leaf.URIs[0].String()) ||
		ownerhttp.MatchesPeerURI(certificate.Leaf, statusPeer) || ownerhttp.MatchesPeerURI(certificate.Leaf, publisherPeer) {
		return nil, nil, errors.New("workload profile plan reader requires a separate identity")
	}
	if !validMaterialPath(entry.Kubernetes.ReadTokenFile) {
		return nil, nil, errors.New("invalid Kubernetes workload identity reader credential path")
	}
	kubeRoots, err := LoadRoots(entry.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, errors.New("cannot load workload profile Kubernetes CA")
	}
	identity, err := kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: entry.ClusterID, Origin: entry.Kubernetes.Origin, RootCAs: kubeRoots, Timeout: budget,
		Credentials: func(ctx context.Context) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			raw, err := readMaterial(entry.Kubernetes.ReadTokenFile, 16<<10, true)
			defer clear(raw)
			if err != nil {
				return "", errors.New("cannot load workload profile Kubernetes reader credential")
			}
			return string(bytes.TrimSpace(raw)), nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	vaultRoots, err := LoadRoots(entry.Vault.CAFile)
	if err != nil {
		return nil, nil, errors.New("cannot load workload profile Vault CA")
	}
	vaultToken, err := readMaterial(entry.Vault.ReadTokenFile, 4096, true)
	defer clear(vaultToken)
	if err != nil {
		return nil, nil, errors.New("cannot load workload profile Vault reader credential")
	}
	vault, err := vaultgrant.NewVaultWorkloadBackend(vaultgrant.VaultWorkloadBackendConfig{
		Origin: entry.Vault.Origin, Namespace: entry.Vault.Namespace, KubernetesMount: entry.Vault.KubernetesMount,
		KVMounts: entry.Vault.KVMounts, Token: string(bytes.TrimSpace(vaultToken)), Roots: vaultRoots,
	})
	if err != nil {
		return nil, nil, err
	}
	reader, err := effectreadback.NewWorkloadProfileReader(effectreadback.WorkloadPlanConfig{
		InstallationID: installation, Target: store.FenceTarget{Kind: "workloads", TargetID: entry.TargetID},
		Owner: ownerhttp.Config{Origin: entry.PlanOwner.Origin, PeerURI: entry.PlanOwner.PeerURI,
			ClientCertificate: certificate, RootCAs: planTLS.RootCAs, Timeout: budget},
	}, func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if plan.ClusterID != entry.ClusterID || plan.VaultAuthMount != "auth/"+entry.Vault.KubernetesMount {
			return false, nil
		}
		address := plan.Scope.Address
		if err := identity.Check(ctx, kubeobserve.ProfileIdentityQuery{
			ClusterID: plan.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
			NamespaceUID: kubeobserve.UID(plan.NamespaceUID), ServiceAccountUID: kubeobserve.UID(plan.ServiceAccountUID),
		}); err != nil {
			if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
				return false, nil
			}
			return false, err
		}
		paths := make([]string, 0, len(plan.Render))
		for _, entry := range plan.Render {
			paths = append(paths, entry.VaultDataPath)
		}
		matches, err := vault.VerifyWorkloadRole(ctx, vaultgrant.VaultWorkloadScope{
			AccountID: address.AccountID, ApplicationID: address.ApplicationID, Role: plan.VaultRole,
			Audience: plan.VaultAudience, DataPaths: paths,
		})
		if errors.Is(err, vaultgrant.ErrVaultRoleDrift) {
			return false, nil
		}
		return matches, err
	})
	if err != nil {
		vault.Close()
		return nil, nil, err
	}
	return reader, vault.Close, nil
}

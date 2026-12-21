// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type workloadProfileAuthority struct {
	TargetID           string                    `json:"targetId"`
	ClusterID          string                    `json:"clusterId"`
	PlanOwner          ReadOwner                 `json:"planOwner"`
	OrderedProfileRead bool                      `json:"orderedProfileRead,omitempty"`
	Kubernetes         workloadKubernetesReader  `json:"kubernetes,omitzero"`
	MaterialAuthority  *ReadOwner                `json:"materialAuthority,omitempty"`
	DirectProjection   *workloadProjectionReader `json:"directProjection"`
}

type workloadKubernetesReader struct {
	Origin        string `json:"origin"`
	CAFile        string `json:"caFile"`
	ReadTokenFile string `json:"readTokenFile"`
}

type workloadProjectionReader struct {
	Owner     ReadOwner `json:"owner"`
	Origin    string    `json:"origin"`
	Namespace string    `json:"namespace"`
	IoriMount string    `json:"ioriKvMount"`
}

func (cfg workloadReadbackConfiguration) loadProfileAuthorities(budget time.Duration) (map[string]effectreadback.WorkloadProfileReader, func(), error) {
	readers := make(map[string]effectreadback.WorkloadProfileReader, len(cfg.ProfileAuthorities))
	for _, entry := range cfg.ProfileAuthorities {
		if readers[entry.TargetID] != nil {
			return nil, nil, errors.New("duplicate workload profile target")
		}
		reader, err := entry.load(cfg.InstallationID, cfg.Reader.CallerURI, cfg.Publisher.CallerURI, budget)
		if err != nil {
			return nil, nil, err
		}
		readers[entry.TargetID] = reader
	}
	return readers, func() {}, nil
}

func (entry workloadProfileAuthority) load(installation, statusPeer, publisherPeer string, budget time.Duration) (effectreadback.WorkloadProfileReader, error) {
	if entry.Kubernetes != (workloadKubernetesReader{}) || entry.MaterialAuthority == nil {
		return nil, errors.New("workload profile identity verification requires the central API and forbids Kubernetes reader configuration")
	}
	if entry.DirectProjection == nil {
		return nil, errors.New("workload profile requires direct Iori workload projection")
	}
	if statusPeer == deliveryProfileCaller || publisherPeer == deliveryProfileCaller || entry.PlanOwner.PeerURI == deliveryProfileCaller {
		return nil, errors.New("workload profile identity verification requires a separate client identity")
	}
	planRead, err := loadWorkloadOwnerTransport(entry.PlanOwner, budget, statusPeer, publisherPeer, deliveryProfileCaller)
	if err != nil {
		return nil, err
	}
	owner := entry.DirectProjection.Owner
	planClient := planRead.ClientCertificate.Leaf.URIs[0].String()
	if owner.PeerURI == planRead.PeerURI || owner.PeerURI == planClient || planRead.PeerURI == planClient ||
		owner.PeerURI == statusPeer || owner.PeerURI == publisherPeer || owner.PeerURI == deliveryProfileCaller {
		return nil, errors.New("workload projection requires a separate owner identity")
	}
	projectionRead, err := loadWorkloadOwnerTransport(owner, budget, statusPeer, publisherPeer,
		planRead.PeerURI, owner.PeerURI, planClient, deliveryProfileCaller)
	if err != nil {
		return nil, err
	}
	identity, err := openDeliveryIdentityVerification(*entry.MaterialAuthority, budget, installation, entry.ClusterID, entry.TargetID, deliveryProfileCaller)
	if err != nil {
		return nil, err
	}
	return entry.loadWithIdentity(installation, planRead, projectionRead, identity)
}

// loadWithTransport is used by the native sampler for its own Kubernetes cluster.
func (entry workloadProfileAuthority) loadWithTransport(installation string, budget time.Duration, planRead, projectionRead ownerhttp.Config) (effectreadback.WorkloadProfileReader, error) {
	if entry.MaterialAuthority != nil {
		return nil, errors.New("native workload profile verification requires direct Kubernetes access")
	}
	identity, err := entry.Kubernetes.load(entry.ClusterID, budget)
	if err != nil {
		return nil, err
	}
	return entry.loadWithIdentity(installation, planRead, projectionRead, identity)
}

func (entry workloadProfileAuthority) loadWithIdentity(installation string, planRead, projectionRead ownerhttp.Config, identity vaultprojection.WorkloadIdentityReader) (effectreadback.WorkloadProfileReader, error) {
	if entry.DirectProjection == nil {
		return nil, errors.New("workload profile requires direct Iori workload projection")
	}
	planCfg := effectreadback.WorkloadPlanConfig{
		InstallationID:     installation,
		Target:             store.FenceTarget{Kind: "workloads", TargetID: entry.TargetID},
		Owner:              planRead,
		OrderedProfileRead: entry.OrderedProfileRead,
	}
	verify, err := entry.loadDirectProjection(planCfg, projectionRead)
	if err != nil {
		return nil, err
	}
	return effectreadback.NewWorkloadProfileReader(planCfg, func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if plan.ClusterID != entry.ClusterID || plan.DirectDelivery == nil {
			return false, nil
		}
		address := plan.Scope.Address
		query := kubeobserve.ProfileIdentityQuery{
			ClusterID: plan.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
			NamespaceUID: kubeobserve.UID(plan.NamespaceUID), ServiceAccountUID: kubeobserve.UID(plan.ServiceAccountUID),
		}
		checkIdentity := func() (bool, error) {
			err := identity.Check(ctx, query)
			if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
				return false, nil
			}
			return err == nil, err
		}
		if matches, err := checkIdentity(); !matches || err != nil {
			return matches, err
		}
		if matches, err := verify(ctx, plan); !matches || err != nil {
			return matches, err
		}
		return checkIdentity()
	})
}

func (cfg workloadKubernetesReader) load(cluster string, budget time.Duration) (*kubeobserve.ProfileIdentityReader, error) {
	if !validMaterialPath(cfg.ReadTokenFile) {
		return nil, errors.New("invalid Kubernetes workload identity reader credential path")
	}
	return cfg.loadWithCredential(cluster, budget, effectTokenFile(cfg.ReadTokenFile, true))
}

func (cfg workloadKubernetesReader) loadWithCredential(cluster string, budget time.Duration,
	credential kubeobserve.CredentialProvider,
) (*kubeobserve.ProfileIdentityReader, error) {
	kubeRoots, err := LoadRoots(cfg.CAFile)
	if err != nil {
		return nil, errors.New("cannot load workload profile Kubernetes CA")
	}
	return kubeobserve.NewProfileIdentityReader(kubeobserve.ProfileIdentityConfig{
		ClusterID: cluster, Origin: cfg.Origin, RootCAs: kubeRoots, Timeout: budget,
		Credentials: credential,
	})
}

func (entry workloadProfileAuthority) loadDirectProjection(plan effectreadback.WorkloadPlanConfig, transport ownerhttp.Config) (effectreadback.WorkloadProfileVerifier, error) {
	cfg := entry.DirectProjection
	reader, err := effectreadback.NewDirectWorkloadProjectionReader(effectreadback.DirectWorkloadProjectionConfig{
		InstallationID: plan.InstallationID, ClusterID: entry.ClusterID, Target: plan.Target, Owner: transport,
		Endpoint: vaultkv.Endpoint{Origin: cfg.Origin, Namespace: cfg.Namespace, KVMount: cfg.IoriMount, AuthMode: vaultkv.AuthKanameJWT},
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, plan *effectreadback.WorkloadPlan) (bool, error) {
		if _, valid := workloadPlanPaths(plan, cfg.IoriMount); !valid {
			return false, nil
		}
		return reader.Verify(ctx, plan)
	}, nil
}

// workloadPlanPaths validates the full render set and projects only paths in
// the installed workload namespace. The database owner checks child namespaces.
func workloadPlanPaths(plan *effectreadback.WorkloadPlan, ioriMount string) ([]string, bool) {
	if plan == nil || len(plan.Bindings) != len(plan.Render) {
		return nil, false
	}
	address := plan.Scope.Address
	bindings := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		if _, duplicate := bindings[binding.Slot]; duplicate {
			return nil, false
		}
		bindings[binding.Slot] = binding
	}
	paths := make([]string, 0, len(plan.Render))
	var kv vaultkv.Client
	for _, render := range plan.Render {
		binding, found := bindings[render.Slot]
		if !found || render.VaultKVVersion <= 0 {
			return nil, false
		}
		delete(bindings, render.Slot)
		if binding.Kind == "database" {
			reference := workloaddelivery.Reference{Path: render.VaultDataPath, Version: strconv.FormatInt(int64(render.VaultKVVersion), 10)}
			if !reference.Valid() || !workloaddelivery.ValidMaterialDigest(render.DatabaseBindingDigest) {
				return nil, false
			}
			continue
		}
		version, err := strconv.ParseInt(binding.Version, 10, 64)
		if err != nil || strconv.FormatInt(version, 10) != binding.Version {
			return nil, false
		}
		path, err := kv.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			Kind: vaultkv.Kind(binding.Kind), ResourceID: binding.ID, Version: version})
		if err != nil || render.VaultKVVersion != 1 || render.VaultDataPath != ioriMount+"/data/"+path || render.DatabaseBindingDigest != "" {
			return nil, false
		}
		paths = append(paths, render.VaultDataPath)
	}
	return paths, true
}

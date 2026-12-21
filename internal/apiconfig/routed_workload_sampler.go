// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type routedWorkloadSamplerConfig struct {
	Version       int                     `json:"version"`
	Binding       routeObservationBinding `json:"binding"`
	Kubernetes    samplerKubernetes       `json:"kubernetes"`
	RouteOwner    ReadOwner               `json:"routeOwner"`
	PlanOwner     ReadOwner               `json:"planOwner"`
	RuntimeReader ReadOwner               `json:"runtimeReader"`
	Publisher     ReadOwner               `json:"publisher"`
}

type samplerKubernetes struct {
	Origin    string `json:"origin"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
}

// The controller holds the read and publication identities. It never binds
// a network listener and consumes only work for its own physical slot.
func openRoutedObservationController(path string) (controlpull.Handler, func(), error) {
	data, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted route observation controller configuration")
	}
	defer clear(data)
	var cfg routedWorkloadSamplerConfig
	if err := decodeStrictJSON(data, &cfg, "route observation controller configuration"); err != nil {
		return nil, nil, err
	}
	b := cfg.Binding
	scope, pin, err := b.compile()
	if cfg.Version != 1 || err != nil || b.Native || !validMaterialPath(cfg.Kubernetes.TokenFile) {
		return nil, nil, errors.New("route observation controller requires a pinned slot, version 1 and a Kubernetes credential")
	}
	budget := b.Timeout.Value()
	transports, err := cfg.transports(budget)
	if err != nil {
		return nil, nil, err
	}
	applied, err := rolloutbridge.NewAppliedClient(transports[0])
	if err != nil {
		return nil, nil, err
	}
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{
		InstallationID: b.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: b.SlotTargetID}, Owner: transports[1],
	})
	if err != nil {
		return nil, nil, err
	}
	runtime, err := effectreadback.NewWorkloadSnapshotClient(b.InstallationID, b.EvidenceTargetID, transports[2])
	if err != nil {
		return nil, nil, err
	}
	publish := transports[3]
	publisher, err := effectreadback.NewWorkloadPublishClient(effectreadback.WorkloadPublishClientConfig{
		InstallationID: b.InstallationID, Origin: publish.Origin, PeerURI: publish.PeerURI,
		ClientCertificate: publish.ClientCertificate, RootCAs: publish.RootCAs, Timeout: budget, MinTLSVersion: publish.MinTLSVersion,
	})
	if err != nil {
		return nil, nil, err
	}

	slot := b.Slot
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, err
	}
	deployment, err := kubeobserve.NewRoutedDeploymentReader(kubeobserve.RoutedDeploymentConfig{
		ClusterID: slot.ClusterID, ContainerName: "app",
		PodProvenanceConfig: slot.podProvenance(cfg.Kubernetes.Origin, roots, cfg.Kubernetes.TokenFile, budget),
	})
	if err != nil {
		return nil, nil, err
	}
	sampler, err := rolloutsampler.New(rolloutsampler.Config{
		Route: scope.Route, Workload: workloadfence.Key{InstallationID: b.InstallationID, OwnerID: b.WorkloadOwnerID, Address: scope.Route.Address, TargetID: b.SlotTargetID},
		Deployment:       workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID, Name: slot.DeploymentName, UID: slot.DeploymentUID},
		EvidenceTargetID: b.EvidenceTargetID, ServiceAccountUID: slot.ServiceAccountUID, ComponentID: slot.ComponentID, Timeout: budget,
	}, applied, plans, deployment, runtime, publisher)
	if err != nil {
		deployment.CloseIdleConnections()
		return nil, nil, err
	}
	handler, err := rolloutbridge.NewSlotObservationReconciler(scope, pin, sampler)
	if err != nil {
		deployment.CloseIdleConnections()
		return nil, nil, err
	}
	return handler, deployment.CloseIdleConnections, nil
}

func (cfg routedWorkloadSamplerConfig) transports(budget time.Duration) ([4]ownerhttp.Config, error) {
	upstreams := [4]ReadOwner{cfg.RouteOwner, cfg.PlanOwner, cfg.RuntimeReader, cfg.Publisher}
	reserved := []string{cfg.Binding.CallerURI, cfg.Binding.ListenerURI}
	for _, upstream := range upstreams {
		if slices.Contains(reserved, upstream.PeerURI) {
			return [4]ownerhttp.Config{}, errors.New("workload sampler requires separate upstream server identities")
		}
		reserved = append(reserved, upstream.PeerURI)
	}
	if cfg.RuntimeReader.Origin == cfg.Publisher.Origin {
		return [4]ownerhttp.Config{}, errors.New("workload sampler requires independent runtime and publication endpoints")
	}
	var result [4]ownerhttp.Config
	for i, upstream := range upstreams {
		transport, err := loadWorkloadOwnerTransport(upstream, budget, reserved...)
		if err != nil {
			return [4]ownerhttp.Config{}, err
		}
		client := transport.ClientCertificate.Leaf.URIs[0].String()
		if slices.Contains(reserved, client) {
			return [4]ownerhttp.Config{}, errors.New("workload sampler requires separate upstream client identities")
		}
		transport.MinTLSVersion = tls.VersionTLS13
		result[i] = transport
		reserved = append(reserved, client)
	}
	return result, nil
}

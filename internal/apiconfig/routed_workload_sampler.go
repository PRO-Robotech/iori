// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type routedWorkloadSamplerConfig struct {
	Version          int                      `json:"version"`
	InstallationID   string                   `json:"installationId"`
	WorkloadOwnerID  string                   `json:"workloadOwnerId"`
	SlotTargetID     string                   `json:"slotTargetId"`
	EvidenceTargetID string                   `json:"evidenceTargetId"`
	RouteTargetID    string                   `json:"routeTargetId"`
	RouteID          string                   `json:"routeId"`
	RouteVersion     string                   `json:"routeVersion"`
	Slot             effectSlot               `json:"slot"`
	Kubernetes       samplerKubernetes        `json:"kubernetes"`
	Timeout          Duration                 `json:"timeout"`
	Listener         workloadReadbackListener `json:"listener"`
	RouteOwner       ReadOwner                `json:"routeOwner"`
	PlanOwner        ReadOwner                `json:"planOwner"`
	RuntimeReader    ReadOwner                `json:"runtimeReader"`
	Publisher        ReadOwner                `json:"publisher"`
}

type samplerKubernetes struct {
	Origin    string `json:"origin"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
}

// OpenRoutedWorkloadSampler prepares the controller-triggered observation
// listener. The installed client identities are distinct across all four
// dependencies. Only the publisher can write the final evidence journal.
func OpenRoutedWorkloadSampler(path string) (*http.Server, error) {
	data, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted workload sampler configuration")
	}
	defer clear(data)
	var cfg routedWorkloadSamplerConfig
	if err := decodeStrictJSON(data, &cfg, "routed workload sampler configuration"); err != nil {
		return nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 3*time.Second || !validMaterialPath(cfg.Kubernetes.TokenFile) {
		return nil, errors.New("workload sampler requires version 1, a timeout up to 3s and a Kubernetes token file")
	}

	server, err := ownerListener(cfg.Listener.Listen, "routed workload sampler", budget)
	if err != nil {
		return nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	serverCertificate := server.TLSConfig.Certificates[0].Leaf
	if serverCertificate == nil || len(serverCertificate.URIs) != 1 ||
		!ownerhttp.ValidPeerURI(cfg.Listener.CallerURI) ||
		!ownerhttp.MatchesPeerURI(serverCertificate, serverCertificate.URIs[0].String()) ||
		serverCertificate.URIs[0].String() == cfg.Listener.CallerURI {
		return nil, errors.New("workload sampler requires distinct exact listener and controller identities")
	}
	transports, err := cfg.transports(budget, serverCertificate.URIs[0].String())
	if err != nil {
		return nil, err
	}
	applied, err := rolloutbridge.NewAppliedClient(transports[0])
	if err != nil {
		return nil, err
	}
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{
		InstallationID: cfg.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: cfg.SlotTargetID}, Owner: transports[1],
	})
	if err != nil {
		return nil, err
	}
	runtime, err := effectreadback.NewWorkloadSnapshotClient(cfg.InstallationID, cfg.EvidenceTargetID, transports[2])
	if err != nil {
		return nil, err
	}
	publish := transports[3]
	publisher, err := effectreadback.NewWorkloadPublishClient(effectreadback.WorkloadPublishClientConfig{
		InstallationID: cfg.InstallationID, Origin: publish.Origin, PeerURI: publish.PeerURI,
		ClientCertificate: publish.ClientCertificate, RootCAs: publish.RootCAs, Timeout: budget, MinTLSVersion: publish.MinTLSVersion,
	})
	if err != nil {
		return nil, err
	}

	slot := cfg.Slot
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, err
	}
	deployment, err := kubeobserve.NewRoutedDeploymentReader(kubeobserve.RoutedDeploymentConfig{
		ClusterID: slot.ClusterID, ContainerName: "app",
		PodProvenanceConfig: kubeobserve.PodProvenanceConfig{
			Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: slot.AccountID,
				MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: budget},
			NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
			Deployment: &kubeobserve.DeploymentProvenancePin{Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
				ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID)},
		},
	})
	if err != nil {
		return nil, err
	}
	address := store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}
	scope := routeledger.Scope{InstallationID: cfg.InstallationID, TargetID: cfg.RouteTargetID, RouteID: cfg.RouteID,
		RouteVersion: cfg.RouteVersion, Address: address}
	sampler, err := rolloutsampler.New(rolloutsampler.Config{
		Route: scope, Workload: workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.WorkloadOwnerID, Address: address, TargetID: cfg.SlotTargetID},
		Deployment: workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
			Name: slot.DeploymentName, UID: slot.DeploymentUID},
		EvidenceTargetID: cfg.EvidenceTargetID, ServiceAccountUID: slot.ServiceAccountUID, ComponentID: slot.ComponentID, Timeout: budget,
	}, applied, plans, deployment, runtime, publisher)
	if err != nil {
		return nil, err
	}
	server.Handler, err = rolloutbridge.NewSampleHandler(rolloutbridge.HandlerConfig{
		Scope: scope, TargetID: cfg.SlotTargetID, PeerURI: cfg.Listener.CallerURI, Timeout: budget,
	}, sampler)
	if err != nil {
		return nil, err
	}
	return server, nil
}

func (cfg routedWorkloadSamplerConfig) transports(budget time.Duration, listenerURI string) ([4]ownerhttp.Config, error) {
	upstreams := [4]ReadOwner{cfg.RouteOwner, cfg.PlanOwner, cfg.RuntimeReader, cfg.Publisher}
	reserved := []string{cfg.Listener.CallerURI, listenerURI}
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
		transport.MinTLSVersion = tls.VersionTLS13
		result[i] = transport
		reserved = append(reserved, transport.ClientCertificate.Leaf.URIs[0].String())
	}
	return result, nil
}

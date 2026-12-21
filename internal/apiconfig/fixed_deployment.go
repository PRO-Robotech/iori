// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// Both processes compile the same mounted inventory. The task carries the
// digest of one entry, never caller-selected object names, labels or auth.
type fixedDeploymentBinding struct {
	cfg    kubernetesStatusReadbackConfig
	scope  deploymentReadbackScope
	key    workloadfence.Key
	object workloadfence.Object
	slot   kubernetesStatusSlot
	pin    [sha256.Size]byte
}

func (c Config) fixedDeploymentBindings() ([]fixedDeploymentBinding, error) {
	settings := c.Platform.Evidence
	if len(settings.KubernetesReadback) == 0 {
		return nil, nil
	}
	cluster := settings.KubernetesReadback[0].Slot.ClusterID
	if (c.CNPGKindWriterFence != nil || c.WorkloadObservations != nil) && cluster != kindDeliveryCluster ||
		settings.InitialWorkloadReadback != nil && cluster != settings.InitialWorkloadReadback.ClusterID ||
		c.Runtime.WorkloadEnrollment != nil && cluster != c.Runtime.WorkloadEnrollment.ClusterID ||
		c.Runtime.Victoria != nil && cluster != c.Runtime.Victoria.ClusterID {
		return nil, errors.New("fixed Deployment slots must use the installed Kubernetes cluster")
	}
	targets := make(map[store.FenceTarget]bool, len(settings.Targets))
	for _, item := range settings.Targets {
		targets[store.FenceTarget{Kind: item.Kind, TargetID: item.TargetID}] = true
	}
	bindings := make([]fixedDeploymentBinding, 0, len(settings.KubernetesReadback))
	seen := make(map[kubernetesStatusSlot]bool)
	for _, cfg := range settings.KubernetesReadback {
		scope, key, object, err := cfg.deploymentPin(c.InstallationID)
		if err != nil {
			return nil, err
		}
		target := store.FenceTarget{Kind: "workloads", TargetID: cfg.EvidenceTargetID}
		if scope.ClusterID != cluster || !jwsv1.ValidID(target.TargetID) || !targets[target] ||
			!targets[store.FenceTarget{Kind: "workloads", TargetID: scope.TargetID}] {
			return nil, errors.New("Kubernetes readback requires the installed protected targets and cluster for its slot")
		}
		if cmd := cfg.WorkloadCommandOwner; cmd != nil {
			if !ownerhttp.ValidPeerURI(cmd.PeerURI) || cfg.RouteTargetID != "" || cfg.RouteID != "" ||
				cfg.RouteVersion != "" || cfg.RouteOwner != (ReadOwner{}) {
				return nil, errors.New("ordinary fixed slot requires only a workload command owner")
			}
		} else {
			route := routeledger.Scope{InstallationID: c.InstallationID, TargetID: cfg.RouteTargetID,
				RouteID: cfg.RouteID, RouteVersion: cfg.RouteVersion, Address: key.Address}
			if !route.Valid() || !targets[store.FenceTarget{Kind: "routes", TargetID: cfg.RouteTargetID}] ||
				!ownerhttp.ValidPeerURI(cfg.RouteOwner.PeerURI) {
				return nil, errors.New("routed fixed slot requires the installed route and its owner")
			}
		}
		slot := kubernetesStatusSlot{
			target: target, address: key.Address, componentID: scope.ComponentID,
			routeID: cfg.RouteID, routeVersion: cfg.RouteVersion,
			clusterID: object.ClusterID, namespaceUID: object.NamespaceUID, deploymentUID: object.UID,
		}
		if seen[slot] {
			return nil, errors.New("duplicate Kubernetes readback binding for one Deployment")
		}
		seen[slot] = true
		raw, err := json.Marshal(struct {
			Installation string
			Config       kubernetesStatusReadbackConfig
		}{c.InstallationID, cfg})
		if err != nil {
			return nil, dborderowner.ErrInvalid
		}
		bindings = append(bindings, fixedDeploymentBinding{
			cfg: cfg, scope: scope, key: key, object: object, slot: slot, pin: sha256.Sum256(raw),
		})
	}
	return bindings, nil
}

type fixedDeploymentTask struct {
	Pin       [sha256.Size]byte
	Nonce     string
	ExpiresAt time.Time
	Query     deploymentReadbackRequest
}

type fixedDeploymentPublication struct {
	RequestSHA256 [sha256.Size]byte
	Observation   deploymentReadbackResponse
}

func (q fixedDeploymentTask) digest() [sha256.Size]byte {
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > 8<<10 {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}

type fixedDeploymentClient struct {
	binding fixedDeploymentBinding
	tasks   *controlpull.Queue
}

func (b fixedDeploymentBinding) client(tasks *controlpull.Queue) deploymentReadbackClient {
	return fixedDeploymentClient{binding: b, tasks: tasks}
}

func (b fixedDeploymentBinding) matches(q fixedDeploymentTask, now time.Time) bool {
	return b.pin != ([sha256.Size]byte{}) && b.pin == q.Pin && q.Query.Scope == b.scope &&
		q.Query.Ordinary == (b.cfg.WorkloadCommandOwner != nil) && jwsv1.ValidJTI(q.Nonce) &&
		now.Before(q.ExpiresAt) && !q.ExpiresAt.After(now.Add(b.cfg.Timeout.Value()))
}

func (b fixedDeploymentBinding) matchesObservation(r deploymentReadbackResponse) bool {
	return r.Scope == b.scope && r.Ordinary == (b.cfg.WorkloadCommandOwner != nil) &&
		string(r.NamespaceUID) == b.object.NamespaceUID && string(r.DeploymentUID) == b.object.UID &&
		string(r.ServiceAccountUID) == b.cfg.Slot.ServiceAccountUID
}

func (c fixedDeploymentClient) Observe(ctx context.Context, query deploymentReadbackRequest) (deploymentReadbackResponse, error) {
	var zero deploymentReadbackResponse
	nonce, err := uuid.NewRandom()
	if err != nil || ctx.Err() != nil {
		return zero, errUnavailableDeploymentObservation
	}
	ctx, cancel := context.WithTimeout(ctx, c.binding.cfg.Timeout.Value())
	defer cancel()
	expires, _ := ctx.Deadline()
	task := fixedDeploymentTask{Pin: c.binding.pin, Nonce: nonce.String(), ExpiresAt: expires.UTC(), Query: query}
	digest := task.digest()
	if digest == ([sha256.Size]byte{}) || !c.binding.matches(task, time.Now()) {
		return zero, errUnavailableDeploymentObservation
	}
	result, err := publishedInfrastructure(ctx, c.tasks, infrastructureRequest{Operation: controlDeployment, Deployment: &task}, nil)
	p := result.Deployment
	if err != nil || p == nil || p.RequestSHA256 != digest || !c.binding.matchesObservation(p.Observation) ||
		ctx.Err() != nil || !time.Now().Before(task.ExpiresAt) {
		return zero, errUnavailableDeploymentObservation
	}
	return p.Observation, nil
}

type fixedDeploymentReader struct {
	binding fixedDeploymentBinding
	reader  deploymentObserver
}

type fixedDeploymentReaders map[[sha256.Size]byte]fixedDeploymentReader

func (slot effectSlot) podProvenance(origin string, roots *x509.CertPool, tokenFile string, budget time.Duration) kubeobserve.PodProvenanceConfig {
	return kubeobserve.PodProvenanceConfig{
		Config: kubeobserve.Config{Origin: origin, RootCAs: roots, Namespace: slot.AccountID,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(tokenFile, true), Timeout: budget},
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
		Deployment: &kubeobserve.DeploymentProvenancePin{
			Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
			ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID),
		},
	}
}

func (c Config) openFixedDeployments(origin, caFile, tokenFile string) (fixedDeploymentReaders, func(), error) {
	bindings, err := c.fixedDeploymentBindings()
	if err != nil || len(bindings) == 0 {
		return nil, nil, dborderowner.ErrInvalid
	}
	roots, err := LoadRoots(caFile)
	if err != nil {
		return nil, nil, err
	}
	readers := make(fixedDeploymentReaders, len(bindings))
	var closeIdle []func()
	closeAll := func() {
		for _, closeReader := range closeIdle {
			closeReader()
		}
	}
	for _, b := range bindings {
		slot := b.cfg.Slot
		reader, err := kubeobserve.NewRoutedDeploymentReader(kubeobserve.RoutedDeploymentConfig{
			ClusterID: slot.ClusterID, ContainerName: "app",
			PodProvenanceConfig: slot.podProvenance(origin, roots, tokenFile, b.cfg.Timeout.Value()),
		})
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		closeIdle = append(closeIdle, reader.CloseIdleConnections)
		readers[b.pin] = fixedDeploymentReader{binding: b, reader: reader}
	}
	return readers, closeAll, nil
}

func (readers fixedDeploymentReaders) observe(ctx context.Context, q fixedDeploymentTask) (fixedDeploymentPublication, error) {
	var zero fixedDeploymentPublication
	entry, ok := readers[q.Pin]
	digest := q.digest()
	if !ok || !entry.binding.matches(q, time.Now()) || digest == ([sha256.Size]byte{}) {
		return zero, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	observation, err := observeFixedDeployment(ctx, entry.binding.scope, q.Query, entry.reader)
	if err != nil || !entry.binding.matchesObservation(observation) || ctx.Err() != nil || !time.Now().Before(q.ExpiresAt) {
		return zero, dborderowner.ErrUnavailable
	}
	return fixedDeploymentPublication{RequestSHA256: digest, Observation: observation}, nil
}

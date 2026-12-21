// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type workloadObservationEndpoint struct {
	LocalController bool      `json:"localController,omitempty"`
	JobTargetID     string    `json:"jobTargetId,omitempty"`
	NodeName        string    `json:"nodeName"`
	Owner           ReadOwner `json:"owner"`
}

type workloadObservationClient struct {
	local         bool
	scope         workloadFactScope
	timeout       time.Duration
	post          func(context.Context, []byte) ([]byte, int, error)
	exchangeLogin func(context.Context, []byte, func([]byte) ([]byte, error)) error
}

func (cfg deploymentReadbackConfiguration) observationScope() (workloadFactScope, error) {
	p, f := cfg.ControllerObservations, cfg.Fence
	if p == nil || f == nil || cfg.Kubernetes != nil || cfg.Slot != nil {
		return workloadFactScope{}, workloadfence.ErrInvalid
	}
	s := workloadFactScope{Local: p.LocalController, Installation: cfg.InstallationID, Target: cfg.TargetID, JobTarget: p.JobTargetID, Controller: f.ControllerID,
		SystemAccount: f.Install.SystemAccountID, Cluster: f.Install.ClusterID, Node: p.NodeName}
	if !s.validObservation() {
		return workloadFactScope{}, workloadfence.ErrInvalid
	}
	if p.LocalController {
		if p.Owner != (ReadOwner{}) {
			return workloadFactScope{}, workloadfence.ErrInvalid
		}
	} else if p.Owner.Origin != cnpgKindWriterFenceOrigin || p.Owner.PeerURI != cnpgKindWriterFenceServer ||
		!validMaterialPath(p.Owner.TLS.CAFile) || !validMaterialPath(p.Owner.TLS.CertificateFile) || !validMaterialPath(p.Owner.TLS.KeyFile) {
		return workloadFactScope{}, workloadfence.ErrInvalid
	}
	return s, nil
}

// Read the projected TLS generation for each fresh connection. The existing
// proxy-to-API credential can rotate its key. No Kubernetes credential or
// fallback transport is available to this client.
func openObservationEndpoint(owner ReadOwner, path string, requestLimit, responseLimit int) (*ownerhttp.Client, error) {
	return openPinnedObservationEndpoint(owner, path, requestLimit, responseLimit, apiruntime.WorkloadObservationCaller, nil)
}

// A separate projection identity may only ask the proof endpoint about its
// pinned Deployment. Check key separation on the very generation we will use.
func openPinnedObservationEndpoint(owner ReadOwner, path string, requestLimit, responseLimit int, caller string,
	separate func(*x509.Certificate) error,
) (*ownerhttp.Client, error) {
	if caller != apiruntime.WorkloadObservationCaller &&
		(path != apiruntime.VaultProofPath || !isScopedVaultProofCaller(caller) || separate == nil) {
		return nil, workloadfence.ErrDenied
	}
	if owner.Origin != cnpgKindWriterFenceOrigin || owner.PeerURI != cnpgKindWriterFenceServer {
		return nil, workloadfence.ErrDenied
	}
	transport, err := loadWorkloadOwnerTransport(owner, workloadContinuityLifetime, owner.PeerURI)
	leaf := transport.ClientCertificate.Leaf
	if err != nil || leaf == nil || !ownerhttp.MatchesPeerURI(leaf, caller) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		!ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) || (separate != nil && separate(leaf) != nil) {
		return nil, workloadfence.ErrDenied
	}
	transport.Path = path
	transport.RequireHTTP2 = path == apiruntime.DatabaseLoginPath || path == apiruntime.VaultProofPath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = requestLimit, responseLimit
	return ownerhttp.New(transport)
}

func (cfg deploymentReadbackConfiguration) openWorkloadObservations(ctx context.Context) (*workloadObservationClient, error) {
	scope, err := cfg.observationScope()
	if err != nil {
		return nil, err
	}
	owner, timeout := cfg.ControllerObservations.Owner, cfg.Timeout.Value()
	if scope.Local {
		return openLocalWorkloadObservations(ctx, localWorkloadSocket, scope, timeout)
	}
	open := func(path string) (*ownerhttp.Client, error) {
		return openObservationEndpoint(owner, path, workloadFactLimit, workloadResultLimit)
	}
	if _, err := open(apiruntime.WorkloadObservationPath); err != nil {
		return nil, err
	}
	slots := make(chan struct{}, 8)
	get := func(ctx context.Context, path string) (*ownerhttp.Client, error) {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		client, err := open(path)
		if err != nil {
			<-slots
		}
		return client, err
	}
	return &workloadObservationClient{scope: scope, timeout: timeout,
		post: func(ctx context.Context, raw []byte) ([]byte, int, error) {
			client, err := get(ctx, apiruntime.WorkloadObservationPath)
			if err != nil {
				return nil, 0, err
			}
			defer func() { <-slots }()
			return client.PostStatus(ctx, raw)
		},
		exchangeLogin: func(ctx context.Context, first []byte, answer func([]byte) ([]byte, error)) error {
			client, err := get(ctx, apiruntime.DatabaseLoginPath)
			if err != nil {
				return err
			}
			defer func() { <-slots }()
			return client.ExchangeLines(ctx, first, answer)
		}}, nil
}

func (c *workloadObservationClient) read(ctx context.Context, deployment *workloadFactDeployment, collection *workloadCollectionRequest) (workloadFactPublication, error) {
	return c.exchange(ctx, workloadFactRequest{Deployment: deployment, Collection: collection})
}

func (c *workloadObservationClient) exchange(ctx context.Context, q workloadFactRequest) (workloadFactPublication, error) {
	var empty workloadFactPublication
	if c == nil || c.post == nil || ctx == nil || ctx.Err() != nil {
		return empty, workloadfence.ErrUnavailable
	}
	q.Version, q.Scope = 1, c.scope
	budget := c.timeout
	if q.Collection != nil && q.Collection.Watch != nil {
		budget = q.lifetime()
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	id, err := uuid.NewRandom()
	if err != nil {
		return empty, workloadfence.ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	q.Nonce, q.ExpiresAt = id.String(), deadline.UTC()
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > workloadFactLimit || !q.valid(c.scope, time.Now()) {
		return empty, workloadfence.ErrInvalid
	}
	reply, status, err := c.post(ctx, raw)
	var publication workloadFactPublication
	if err != nil || status != http.StatusOK || len(reply) > workloadResultLimit || !decodeDatabaseOwnerPacket(reply, &publication) ||
		ctx.Err() != nil || !publication.matches(q, time.Now()) {
		return empty, workloadfence.ErrUnavailable
	}
	return publication, nil
}

func (c *workloadObservationClient) physical(ctx context.Context, key workloadfence.Key, object workloadfence.Object) (workloadfence.ObjectState, error) {
	d := &workloadFactDeployment{Address: key.Address, DeploymentUID: object.UID, NamespaceUID: object.NamespaceUID}
	wantKey, wantObject := (workloadFactRequest{Scope: c.scope, Deployment: d}).objects()
	if key != wantKey || object != wantObject {
		return workloadfence.ObjectState{}, workloadfence.ErrDenied
	}
	p, err := c.read(ctx, d, nil)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	return *p.State, nil
}

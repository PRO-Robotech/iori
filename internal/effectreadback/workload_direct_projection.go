// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	directWorkloadProjectionPath = "/v1/read-back-workload-projection"
	directProjectionClockSkew    = 5 * time.Second
)

type DirectWorkloadProjectionConfig struct {
	InstallationID string
	ClusterID      string
	Target         store.FenceTarget
	Endpoint       vaultkv.Endpoint
	Owner          ownerhttp.Config
}

// DirectWorkloadProjectionReader checks the live Kaname projection through a
// pinned, read-only owner. This channel has no Vault value credentials.
type DirectWorkloadProjectionReader struct {
	installation string
	cluster      string
	target       store.FenceTarget
	endpoint     directProjectionEndpoint
	owner        *ownerhttp.Client
}

type directProjectionEndpoint struct {
	Origin    string `json:"origin"`
	Namespace string `json:"namespace"`
	KVMount   string `json:"ioriKvMount"`
}

type directProjectionRequest struct {
	Version     int                      `json:"version"`
	RequestID   string                   `json:"requestId"`
	Scope       wireScope                `json:"scope"`
	Target      store.FenceTarget        `json:"target"`
	ComponentID string                   `json:"componentId"`
	Vault       directProjectionEndpoint `json:"vault"`
	Plan        json.RawMessage          `json:"plan"`
}

type directProjectionResponse struct {
	Version       int       `json:"version"`
	RequestID     string    `json:"requestId"`
	RequestDigest string    `json:"requestDigest"`
	Result        string    `json:"result"`
	MeasuredAt    timestamp `json:"measuredAt"`
	ReadAt        timestamp `json:"readAt"`
}

func NewDirectWorkloadProjectionReader(cfg DirectWorkloadProjectionConfig) (*DirectWorkloadProjectionReader, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Endpoint.Origin)
	if err != nil || !wireIDPattern.MatchString(cfg.InstallationID) || !referencePattern.MatchString(cfg.ClusterID) ||
		cfg.Target.Kind != "workloads" || !referencePattern.MatchString(cfg.Target.TargetID) ||
		cfg.Endpoint.AuthMode != vaultkv.AuthKanameJWT || cfg.Endpoint.Validate() != nil {
		return nil, errOwnerConfig
	}
	transport := cfg.Owner
	transport.Path = directWorkloadProjectionPath
	transport.RequestLimit, transport.ResponseLimit = 256<<10, 8<<10
	transport.MinTLSVersion = tls.VersionTLS13
	owner, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &DirectWorkloadProjectionReader{installation: cfg.InstallationID, cluster: cfg.ClusterID, target: cfg.Target,
		owner: owner, endpoint: directProjectionEndpoint{
			Origin: origin, Namespace: cfg.Endpoint.Namespace, KVMount: cfg.Endpoint.KVMount,
		}}, nil
}

func (r *DirectWorkloadProjectionReader) Verify(ctx context.Context, plan *WorkloadPlan) (bool, error) {
	if r == nil || r.owner == nil || plan == nil || plan.DirectDelivery == nil || plan.Target != r.target || plan.ClusterID != r.cluster {
		return false, errMalformedEvidence
	}
	scope, err := newWireScope(r.installation, plan.Scope)
	if err != nil {
		return false, err
	}
	data, err := projectionPlanData(r.installation, plan)
	if err != nil {
		return false, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return false, errOwnerUnavailable
	}
	request := directProjectionRequest{Version: 1, RequestID: id.String(), Scope: scope,
		Target: plan.Target, ComponentID: plan.ComponentID, Vault: r.endpoint, Plan: data}
	body, err := json.Marshal(request)
	if err != nil {
		return false, errMalformedEvidence
	}
	started := time.Now()
	raw, err := r.owner.Post(ctx, body)
	completed := time.Now()
	if err != nil || ctx.Err() != nil {
		return false, errOwnerUnavailable
	}
	var response directProjectionResponse
	if decodeObject(raw, &response) != nil || response.Version != request.Version || response.RequestID != request.RequestID ||
		response.RequestDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(body)) ||
		response.MeasuredAt.Before(started.Add(-directProjectionClockSkew)) || response.ReadAt.Before(response.MeasuredAt.Time) ||
		response.ReadAt.After(completed.Add(directProjectionClockSkew)) {
		return false, errOwnerUnavailable
	}
	switch response.Result {
	case statusevidence.Confirmed:
		return true, nil
	case statusevidence.MissingOrMismatch:
		return false, nil
	default:
		return false, errOwnerUnavailable
	}
}

func projectionPlanData(installation string, plan *WorkloadPlan) ([]byte, error) {
	bindings := make([]bindingData, 0, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		bindings = append(bindings, bindingData{Kind: binding.Kind, ID: binding.ID, Version: binding.Version, Slot: binding.Slot})
	}
	data, err := json.Marshal(workloadPlanData{
		ProfileID: plan.ProfileID, ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID,
		VaultAuthMount: plan.VaultAuthMount, VaultRole: plan.VaultRole, VaultAudience: plan.VaultAudience, ACLDigest: plan.ACLDigest,
		LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest, DirectDelivery: plan.DirectDelivery,
		Render: plan.Render, Bindings: bindings,
	})
	if err != nil {
		return nil, errMalformedEvidence
	}
	return CanonicalApprovedWorkloadPlan(ApprovedWorkloadPlan{Data: data, Selection: WorkloadProfileQuery{
		InstallationID: installation, Scope: plan.Scope, Target: plan.Target, ComponentID: plan.ComponentID, ProfileID: plan.ProfileID,
	}})
}

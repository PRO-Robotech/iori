// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	SamplePath     = "/v1/rollout/slot:sample"
	maxSampleBytes = 64 << 10
)

type slotSampler interface {
	Sample(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error)
}

type sampleRequest struct {
	Version          int                 `json:"version"`
	Scope            scopeWire           `json:"scope"`
	Fence            fenceWire           `json:"fence"`
	TargetID         string              `json:"targetId"`
	ProtectedTargets []store.FenceTarget `json:"protectedTargets"`
	Replicas         int32               `json:"replicas"`
}

type sampleResponse struct {
	Version     int       `json:"version"`
	Scope       scopeWire `json:"scope"`
	Fence       fenceWire `json:"fence"`
	TargetID    string    `json:"targetId"`
	ObservedAt  string    `json:"observedAt"`
	InstanceIDs []string  `json:"instanceIds"`
	SnapshotID  string    `json:"snapshotId"`
}

func (r sampleRequest) valid() bool {
	return r.Version == wireVersion && r.Scope.scope().Valid() && r.Fence.valid() &&
		jwsv1.ValidID(r.TargetID) && len(r.ProtectedTargets) > 0 && len(r.ProtectedTargets) <= store.MaxFenceTargets &&
		r.Replicas > 0 && r.Replicas <= routeledger.MaxPoolInstances
}

func (r sampleRequest) matches(reply sampleResponse) bool {
	now := time.Now()
	at := reply.observationTime()
	if reply.Version != wireVersion || reply.Scope != r.Scope || reply.Fence != r.Fence || reply.TargetID != r.TargetID ||
		!jwsv1.ValidID(reply.SnapshotID) || len(reply.InstanceIDs) != int(r.Replicas) ||
		at.IsZero() || at.Nanosecond()%int(time.Millisecond) != 0 || at.After(now) ||
		!now.Before(at.Add(routeledger.PoolObservationLifetime)) {
		return false
	}
	for i, id := range reply.InstanceIDs {
		if !jwsv1.ValidID(id) || (i != 0 && reply.InstanceIDs[i-1] >= id) {
			return false
		}
	}
	return true
}

func (r sampleResponse) observationTime() time.Time {
	at, err := time.Parse(routeledger.ObservationTimeLayout, r.ObservedAt)
	if err != nil || at.Format(routeledger.ObservationTimeLayout) != r.ObservedAt {
		return time.Time{}
	}
	return at
}

// NewSampleHandler lets the installed controller request and receive a
// confirmed observation. The request cannot supply runtime claims or epochs.
func NewSampleHandler(config HandlerConfig, sampler slotSampler) (http.Handler, error) {
	return newBoundedHandler(config, SamplePath, maxSampleBytes, sampler, func(ctx context.Context, raw []byte) (any, error) {
		var input sampleRequest
		if !decodeWire(raw, &input) || !input.valid() {
			return nil, routeledger.ErrInvalid
		}
		if input.Scope.scope() != config.Scope || input.TargetID != config.TargetID {
			return nil, errForbidden
		}
		result, err := sampler.Sample(ctx, rolloutsampler.Request{Fence: input.Fence.fence(),
			ProtectedTargets: input.ProtectedTargets, Replicas: input.Replicas})
		if errors.Is(err, rolloutsampler.ErrInvalid) {
			return nil, routeledger.ErrInvalid
		}
		reply := sampleResponse{Version: wireVersion, Scope: input.Scope, Fence: input.Fence, TargetID: input.TargetID,
			ObservedAt:  result.Selection.ObservedAt.UTC().Format(routeledger.ObservationTimeLayout),
			InstanceIDs: result.Selection.InstanceIDs, SnapshotID: result.SnapshotID}
		if err != nil || !input.matches(reply) {
			return nil, routeledger.ErrUnavailable
		}
		return reply, nil
	})
}

type SampleClient struct{ owner *ownerhttp.Client }

func NewSampleClient(config ownerhttp.Config) (*SampleClient, error) {
	config.Path, config.MinTLSVersion = SamplePath, tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxSampleBytes, maxSampleBytes
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &SampleClient{owner: owner}, nil
}

func (c *SampleClient) Sample(ctx context.Context, scope routeledger.Scope, targetID string,
	request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	input := sampleRequest{Version: wireVersion, Scope: wireScope(scope), TargetID: targetID, Fence: wireFence(request.Fence),
		ProtectedTargets: request.ProtectedTargets, Replicas: request.Replicas}
	if !input.valid() {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	var reply sampleResponse
	if !exchange(ctx, c.owner, input, &reply) || !input.matches(reply) {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	return rolloutsampler.Observation{SnapshotID: reply.SnapshotID,
		Selection: routeledger.PoolSelection{ObservedAt: reply.observationTime(), InstanceIDs: reply.InstanceIDs}}, nil
}

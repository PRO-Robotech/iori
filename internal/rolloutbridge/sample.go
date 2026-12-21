// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	SamplePath     = "/v1/rollout/slot:sample"
	maxSampleBytes = 64 << 10
	beginSample    = "begin"
	finishSample   = "finish"
)

type slotSampler interface {
	Sample(context.Context, rolloutsampler.Request) (rolloutsampler.Observation, error)
	BeginSample(context.Context, rolloutsampler.Request) (rolloutsampler.Window, error)
	FinishSample(context.Context, rolloutsampler.Request, string, time.Time) (rolloutsampler.Observation, error)
}

type exactSourceSlotSampler interface {
	FinishSampleFrom(context.Context, rolloutsampler.Request, string, time.Time, string) (rolloutsampler.Observation, error)
}

type sampleRequest struct {
	Version          int                 `json:"version"`
	Scope            scopeWire           `json:"scope"`
	Fence            fenceWire           `json:"fence"`
	TargetID         string              `json:"targetId"`
	ProtectedTargets []store.FenceTarget `json:"protectedTargets"`
	Replicas         int32               `json:"replicas"`
	Action           string              `json:"action,omitempty"`
	WindowID         string              `json:"windowId,omitempty"`
	ObservedAt       string              `json:"observedAt,omitempty"`
	SourceSnapshotID string              `json:"sourceSnapshotId,omitempty"`
}

type sampleResponse struct {
	Version          int       `json:"version"`
	Scope            scopeWire `json:"scope"`
	Fence            fenceWire `json:"fence"`
	TargetID         string    `json:"targetId"`
	ObservedAt       string    `json:"observedAt,omitempty"`
	InstanceIDs      []string  `json:"instanceIds,omitempty"`
	SnapshotID       string    `json:"snapshotId,omitempty"`
	WindowID         string    `json:"windowId,omitempty"`
	NotBefore        string    `json:"notBefore,omitempty"`
	ExpiresAt        string    `json:"expiresAt,omitempty"`
	SourceSnapshotID string    `json:"sourceSnapshotId,omitempty"`
}

func (r sampleRequest) valid() bool {
	if r.Version != wireVersion || !r.Scope.scope().Valid() || !r.Fence.valid() ||
		!jwsv1.ValidID(r.TargetID) || len(r.ProtectedTargets) == 0 || len(r.ProtectedTargets) > store.MaxFenceTargets ||
		r.Replicas <= 0 || r.Replicas > routeledger.MaxPoolInstances {
		return false
	}
	switch r.Action {
	case "", beginSample:
		return r.WindowID == "" && r.ObservedAt == "" && r.SourceSnapshotID == ""
	case finishSample:
		return jwsv1.ValidID(r.WindowID) && wholeMillisecond(parseSampleTime(r.ObservedAt)) &&
			(r.SourceSnapshotID == "" || jwsv1.ValidID(r.SourceSnapshotID))
	default:
		return false
	}
}

func (r sampleRequest) matches(reply sampleResponse) bool {
	if reply.Version != wireVersion || reply.Scope != r.Scope || reply.Fence != r.Fence || reply.TargetID != r.TargetID ||
		reply.SourceSnapshotID != r.SourceSnapshotID {
		return false
	}
	now := time.Now()
	if r.Action == beginSample {
		return reply.ObservedAt == "" && len(reply.InstanceIDs) == 0 && reply.SnapshotID == "" && validWindow(reply.window(), now)
	}
	at := reply.observationTime()
	count := len(reply.InstanceIDs)
	if reply.WindowID != r.WindowID || reply.NotBefore != "" || reply.ExpiresAt != "" ||
		!jwsv1.ValidID(reply.SnapshotID) || count == 0 || count > int(r.Replicas) || !wholeMillisecond(at) || at.After(now) {
		return false
	}
	if (r.Action == finishSample && r.ObservedAt != reply.ObservedAt) ||
		(r.Action == "" && !now.Before(at.Add(routeledger.PoolObservationLifetime))) {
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
	return parseSampleTime(r.ObservedAt)
}

func (r sampleResponse) window() rolloutsampler.Window {
	return rolloutsampler.Window{ID: r.WindowID, NotBefore: parseSampleTime(r.NotBefore), ExpiresAt: parseSampleTime(r.ExpiresAt)}
}

func validWindow(window rolloutsampler.Window, now time.Time) bool {
	return jwsv1.ValidID(window.ID) && wholeMillisecond(window.NotBefore) &&
		!window.NotBefore.After(now.Add(statusevidence.MaxFutureSkew)) && window.ExpiresAt.After(now) &&
		window.ExpiresAt.Equal(window.NotBefore.Add(rolloutsampler.WindowLifetime))
}

func parseSampleTime(raw string) time.Time {
	at, err := time.Parse(routeledger.ObservationTimeLayout, raw)
	if err != nil || at.Format(routeledger.ObservationTimeLayout) != raw {
		return time.Time{}
	}
	return at
}

func wholeMillisecond(at time.Time) bool {
	return at.Unix() > 0 && at.Year() <= 9999 && at.Nanosecond()%int(time.Millisecond) == 0
}

func slotObservationOperation(scope NativeSampleScope, pin [32]byte) observationOperation[sampleRequest, sampleResponse] {
	return observationOperation[sampleRequest, sampleResponse]{mode: slotObservation, scope: scope, pin: pin,
		validate: validateSlotObservation, matches: sampleRequest.matches}
}

func validateSlotObservation(request *sampleRequest, scope NativeSampleScope) (observationInstruction, error) {
	if !request.valid() {
		return observationInstruction{}, routeledger.ErrInvalid
	}
	if request.Scope.scope() != scope.Route || request.TargetID != scope.SlotTargetID ||
		request.Fence.ControllerID != scope.ControllerID {
		return observationInstruction{}, errForbidden
	}
	targets, ok := observationTargets(request.ProtectedTargets, request.Fence, scope.Route.TargetID,
		scope.SlotTargetID, scope.EvidenceTargetID)
	if !ok {
		return observationInstruction{}, routeledger.ErrInvalid
	}
	request.ProtectedTargets = targets
	action := request.Action
	if action == "" {
		action = immediateSample
	}
	return observationInstruction{action: action}, nil
}

// NewSlotObservationReconciler observes and publishes slot state for jobs
// pulled by the installed controller. The sampler owns its observation windows.
func NewSlotObservationReconciler(scope NativeSampleScope, pin [32]byte, sampler slotSampler) (controlpull.Handler, error) {
	if !validObservationProfile(scope, pin) || nilOwner(sampler) {
		return nil, routeledger.ErrInvalid
	}
	return slotObservationOperation(scope, pin).reconciler(func(ctx context.Context, request sampleRequest) (sampleResponse, error) {
		reply, err := request.sample(ctx, sampler)
		if errors.Is(err, rolloutsampler.ErrInvalid) {
			return sampleResponse{}, routeledger.ErrInvalid
		}
		return reply, err
	}), nil
}

func (r sampleRequest) sample(ctx context.Context, sampler slotSampler) (sampleResponse, error) {
	request := rolloutsampler.Request{Fence: r.Fence.fence(), ProtectedTargets: r.ProtectedTargets, Replicas: r.Replicas}
	reply := sampleResponse{Version: wireVersion, Scope: r.Scope, Fence: r.Fence, TargetID: r.TargetID,
		WindowID: r.WindowID, SourceSnapshotID: r.SourceSnapshotID}
	if r.Action == beginSample {
		window, err := sampler.BeginSample(ctx, request)
		reply.WindowID = window.ID
		reply.NotBefore = window.NotBefore.UTC().Format(routeledger.ObservationTimeLayout)
		reply.ExpiresAt = window.ExpiresAt.UTC().Format(routeledger.ObservationTimeLayout)
		return reply, err
	}
	var result rolloutsampler.Observation
	var err error
	if r.Action == finishSample && r.SourceSnapshotID != "" {
		sourceSampler, ok := sampler.(exactSourceSlotSampler)
		if !ok {
			return sampleResponse{}, rolloutsampler.ErrInvalid
		}
		result, err = sourceSampler.FinishSampleFrom(ctx, request, r.WindowID, parseSampleTime(r.ObservedAt), r.SourceSnapshotID)
	} else if r.Action == finishSample {
		result, err = sampler.FinishSample(ctx, request, r.WindowID, parseSampleTime(r.ObservedAt))
	} else {
		result, err = sampler.Sample(ctx, request)
	}
	reply.ObservedAt = result.Selection.ObservedAt.UTC().Format(routeledger.ObservationTimeLayout)
	reply.InstanceIDs, reply.SnapshotID = result.Selection.InstanceIDs, result.SnapshotID
	return reply, err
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
	reply, err := c.readSample(ctx, wireSample(scope, targetID, request))
	return reply.observation(), err
}

// BeginSample obtains a native bracket before the controller gathers HTTPS evidence.
func (c *SampleClient) BeginSample(ctx context.Context, scope routeledger.Scope, targetID string,
	request rolloutsampler.Request) (rolloutsampler.Window, error) {
	input := wireSample(scope, targetID, request)
	input.Action = beginSample
	reply, err := c.readSample(ctx, input)
	return reply.window(), err
}

// FinishSample asks the observer to prove the selected common millisecond.
func (c *SampleClient) FinishSample(ctx context.Context, scope routeledger.Scope, targetID string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	return c.finishSample(ctx, scope, targetID, request, window, at, "")
}

func (c *SampleClient) FinishSampleFrom(ctx context.Context, scope routeledger.Scope, targetID string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time, sourceID string) (rolloutsampler.Observation, error) {
	if !jwsv1.ValidID(sourceID) {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	return c.finishSample(ctx, scope, targetID, request, window, at, sourceID)
}

func (c *SampleClient) finishSample(ctx context.Context, scope routeledger.Scope, targetID string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time, sourceID string) (rolloutsampler.Observation, error) {
	if !validWindow(window, time.Now()) || at.Before(window.NotBefore) || !at.Before(window.ExpiresAt) {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	input := wireSample(scope, targetID, request)
	input.Action, input.WindowID, input.ObservedAt = finishSample, window.ID, at.UTC().Format(routeledger.ObservationTimeLayout)
	input.SourceSnapshotID = sourceID
	reply, err := c.readSample(ctx, input)
	return reply.observation(), err
}

func wireSample(scope routeledger.Scope, targetID string, request rolloutsampler.Request) sampleRequest {
	return sampleRequest{Version: wireVersion, Scope: wireScope(scope), TargetID: targetID, Fence: wireFence(request.Fence),
		ProtectedTargets: request.ProtectedTargets, Replicas: request.Replicas}
}

func (c *SampleClient) readSample(ctx context.Context, input sampleRequest) (sampleResponse, error) {
	if !input.valid() {
		return sampleResponse{}, routeledger.ErrInvalid
	}
	var reply sampleResponse
	if c == nil || !exchange(ctx, c.owner, input, &reply) || !input.matches(reply) {
		return sampleResponse{}, routeledger.ErrUnavailable
	}
	return reply, nil
}

func (r sampleResponse) observation() rolloutsampler.Observation {
	return rolloutsampler.Observation{SnapshotID: r.SnapshotID,
		Selection: routeledger.PoolSelection{ObservedAt: r.observationTime(), InstanceIDs: r.InstanceIDs}}
}

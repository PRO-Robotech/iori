// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const NativeSamplePath = "/v1/rollout/native-workload:sample"

// NativeSampleScope is the fixed route, workload and controller pairing for
// one node-native sampler. The fence comes from the current reconciliation.
type NativeSampleScope struct {
	Route            routeledger.Scope
	SlotTargetID     string
	EvidenceTargetID string
	ComponentID      string
	ControllerID     string
}

func (s NativeSampleScope) valid() bool {
	return s.Route.Valid() && jwsv1.ValidID(s.SlotTargetID) && jwsv1.ValidID(s.EvidenceTargetID) &&
		jwsv1.ValidID(s.ComponentID) && jwsv1.ValidID(s.ControllerID)
}

type nativeSampleBinding struct {
	Route            scopeWire `json:"route"`
	SlotTargetID     string    `json:"slotTargetId"`
	EvidenceTargetID string    `json:"evidenceTargetId"`
	ComponentID      string    `json:"componentId"`
	Fence            fenceWire `json:"fence"`
}

func (b nativeSampleBinding) scope() NativeSampleScope {
	return NativeSampleScope{Route: b.Route.scope(), SlotTargetID: b.SlotTargetID, EvidenceTargetID: b.EvidenceTargetID,
		ComponentID: b.ComponentID, ControllerID: b.Fence.ControllerID}
}

type nativeSampleWindow struct {
	ID        string `json:"id"`
	NotBefore string `json:"notBefore"`
	ExpiresAt string `json:"expiresAt"`
}

func (w nativeSampleWindow) window() rolloutsampler.Window {
	return rolloutsampler.Window{ID: w.ID, NotBefore: parseSampleTime(w.NotBefore), ExpiresAt: parseSampleTime(w.ExpiresAt)}
}

func wireNativeSampleWindow(w rolloutsampler.Window) nativeSampleWindow {
	return nativeSampleWindow{ID: w.ID, NotBefore: w.NotBefore.UTC().Format(routeledger.ObservationTimeLayout),
		ExpiresAt: w.ExpiresAt.UTC().Format(routeledger.ObservationTimeLayout)}
}

type nativeSampleRequest struct {
	Version          int                 `json:"version"`
	Binding          nativeSampleBinding `json:"binding"`
	ProtectedTargets []store.FenceTarget `json:"protectedTargets"`
	Replicas         int32               `json:"replicas"`
	Action           string              `json:"action"`
	Window           *nativeSampleWindow `json:"window,omitempty"`
	ObservedAt       string              `json:"observedAt,omitempty"`
}

func (r *nativeSampleRequest) validate() bool {
	if r.Version != wireVersion || !r.Binding.scope().valid() || !r.Binding.Fence.valid() ||
		r.Replicas < 1 || r.Replicas > routeledger.MaxPoolInstances {
		return false
	}
	targets, ok := observationTargets(r.ProtectedTargets, r.Binding.Fence, r.Binding.Route.TargetID,
		r.Binding.SlotTargetID, r.Binding.EvidenceTargetID)
	if !ok {
		return false
	}
	r.ProtectedTargets = targets
	switch r.Action {
	case beginSample:
		return r.Window == nil && r.ObservedAt == ""
	case finishSample:
		return r.Window != nil && jwsv1.ValidID(r.Window.ID) && wholeMillisecond(parseSampleTime(r.ObservedAt))
	default:
		return false
	}
}

func nativeObservationOperation(scope NativeSampleScope, pin [32]byte) observationOperation[nativeSampleRequest, nativeSampleResponse] {
	return observationOperation[nativeSampleRequest, nativeSampleResponse]{mode: nativeObservation, scope: scope, pin: pin,
		validate: validateNativeObservation, matches: func(request nativeSampleRequest, reply nativeSampleResponse) bool {
			return request.matches(reply, time.Now())
		}}
}

func validateNativeObservation(request *nativeSampleRequest, scope NativeSampleScope) (observationInstruction, error) {
	if !request.validate() {
		return observationInstruction{}, routeledger.ErrInvalid
	}
	if request.Binding.scope() != scope {
		return observationInstruction{}, errForbidden
	}
	instruction := observationInstruction{action: request.Action}
	if request.Action == finishSample {
		window := request.Window.window()
		now := time.Now()
		if !validNativeSampleWindow(window, now) || !validNativeSamplePoint(window, parseSampleTime(request.ObservedAt), now) {
			return observationInstruction{}, routeledger.ErrUnavailable
		}
		instruction.deadline = window.ExpiresAt
	}
	return instruction, nil
}

type nativeSampleResponse struct {
	Version     int                 `json:"version"`
	Binding     nativeSampleBinding `json:"binding"`
	Window      nativeSampleWindow  `json:"window"`
	ObservedAt  string              `json:"observedAt,omitempty"`
	InstanceIDs []string            `json:"instanceIds,omitempty"`
	SnapshotID  string              `json:"snapshotId,omitempty"`
}

func (r nativeSampleRequest) matches(reply nativeSampleResponse, now time.Time) bool {
	if reply.Version != wireVersion || reply.Binding != r.Binding || !validNativeSampleWindow(reply.Window.window(), now) {
		return false
	}
	if r.Action == beginSample {
		return reply.ObservedAt == "" && len(reply.InstanceIDs) == 0 && reply.SnapshotID == ""
	}
	return r.Window != nil && reply.Window == *r.Window && reply.ObservedAt == r.ObservedAt &&
		jwsv1.ValidID(reply.SnapshotID) && validNativeReadyIDs(reply.InstanceIDs, r.Replicas)
}

func validNativeReadyIDs(ids []string, replicas int32) bool {
	if len(ids) == 0 || len(ids) > int(replicas) {
		return false
	}
	for i, id := range ids {
		if !jwsv1.ValidID(id) || (i > 0 && ids[i-1] >= id) {
			return false
		}
	}
	return true
}

func validNativeSampleWindow(window rolloutsampler.Window, now time.Time) bool {
	// Begin rounds only NotBefore, to the next millisecond. Preserve the
	// observer's exact expiry and the original lifetime from its own clock.
	lifetime := window.ExpiresAt.Sub(window.NotBefore)
	return jwsv1.ValidID(window.ID) && wholeMillisecond(window.NotBefore) && window.ExpiresAt.After(now) &&
		!window.NotBefore.After(now.Add(statusevidence.MaxFutureSkew)) &&
		lifetime >= workloadobservation.SnapshotWindowLifetime-time.Millisecond && lifetime < workloadobservation.SnapshotWindowLifetime
}

func validNativeSamplePoint(window rolloutsampler.Window, at, now time.Time) bool {
	return wholeMillisecond(at) && !at.Before(window.NotBefore) && at.Before(window.ExpiresAt) && !at.After(now)
}

// NativeSampleClient selects a point in a pinned owner’s native observation
// window. Runtime and publication credentials remain in the observer.
type NativeSampleClient struct {
	owner *ownerhttp.Client
	scope NativeSampleScope
}

var _ StatusSampler = (*NativeSampleClient)(nil)

func NewNativeSampleClient(config ownerhttp.Config, scope NativeSampleScope) (*NativeSampleClient, error) {
	if !scope.valid() {
		return nil, routeledger.ErrInvalid
	}
	config.Path, config.MinTLSVersion = NativeSamplePath, tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxSampleBytes, maxSampleBytes
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &NativeSampleClient{owner: owner, scope: scope}, nil
}

func (c *NativeSampleClient) BeginSample(ctx context.Context, scope routeledger.Scope, slotTargetID string,
	request rolloutsampler.Request) (rolloutsampler.Window, error) {
	if c == nil {
		return rolloutsampler.Window{}, routeledger.ErrUnavailable
	}
	input := c.request(scope, slotTargetID, request)
	input.Action = beginSample
	reply, err := c.exchange(ctx, input)
	if err != nil {
		return rolloutsampler.Window{}, err
	}
	return reply.Window.window(), nil
}

func (c *NativeSampleClient) FinishSample(ctx context.Context, scope routeledger.Scope, slotTargetID string,
	request rolloutsampler.Request, window rolloutsampler.Window, at time.Time) (rolloutsampler.Observation, error) {
	if c == nil {
		return rolloutsampler.Observation{}, routeledger.ErrUnavailable
	}
	now := time.Now()
	if !validNativeSampleWindow(window, now) || !validNativeSamplePoint(window, at, now) {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	input := c.request(scope, slotTargetID, request)
	wireWindow := wireNativeSampleWindow(window)
	input.Action, input.Window, input.ObservedAt = finishSample, &wireWindow, at.UTC().Format(routeledger.ObservationTimeLayout)
	ctx, cancel := context.WithDeadline(ctx, window.ExpiresAt)
	defer cancel()
	reply, err := c.exchange(ctx, input)
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	return rolloutsampler.Observation{SnapshotID: reply.SnapshotID,
		Selection: routeledger.PoolSelection{ObservedAt: parseSampleTime(reply.ObservedAt), InstanceIDs: reply.InstanceIDs}}, nil
}

func (c *NativeSampleClient) request(scope routeledger.Scope, slotTargetID string, request rolloutsampler.Request) nativeSampleRequest {
	return nativeSampleRequest{Version: wireVersion, Replicas: request.Replicas, ProtectedTargets: request.ProtectedTargets,
		Binding: nativeSampleBinding{Route: wireScope(scope), SlotTargetID: slotTargetID,
			EvidenceTargetID: c.scope.EvidenceTargetID, ComponentID: c.scope.ComponentID, Fence: wireFence(request.Fence)}}
}

func (c *NativeSampleClient) exchange(ctx context.Context, input nativeSampleRequest) (nativeSampleResponse, error) {
	if !input.validate() || input.Binding.scope() != c.scope {
		return nativeSampleResponse{}, routeledger.ErrInvalid
	}
	var reply nativeSampleResponse
	if !exchange(ctx, c.owner, input, &reply) || !input.matches(reply, time.Now()) {
		return nativeSampleResponse{}, routeledger.ErrUnavailable
	}
	return reply, nil
}

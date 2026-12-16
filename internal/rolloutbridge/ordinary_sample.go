// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const OrdinarySamplePath = "/v1/ordinary-workload:sample"

// ErrOrdinaryObservationUnavailable means the observer did not confirm a sample.
var ErrOrdinaryObservationUnavailable = errors.New("ordinary workload observation unavailable")

// ErrOrdinaryOpeningUnavailable is a temporary refusal by the pinned observer.
// The observer logs its local reason, which can be normal before a Pod is ready.
var ErrOrdinaryOpeningUnavailable = fmt.Errorf("%w: opening deferred", ErrOrdinaryObservationUnavailable)

// OrdinarySamplePin binds one controller connection to one workload observer.
// The requested generation and revision must match the observer's active plan.
type OrdinarySamplePin struct {
	InstallationID, TargetID, ComponentID string
	Address                               store.Address
}

func (p OrdinarySamplePin) valid() bool {
	return jwsv1.ValidID(p.InstallationID) && jwsv1.ValidID(p.TargetID) && jwsv1.ValidID(p.ComponentID) &&
		jwsv1.ValidID(p.Address.AccountID) && jwsv1.ValidID(p.Address.ProjectID) &&
		jwsv1.ValidApplicationID(p.Address.ApplicationID) && jwsv1.ValidEnvironmentID(p.Address.EnvironmentID)
}

type ordinarySampleBinding struct {
	InstallationID string      `json:"installationId"`
	TargetID       string      `json:"targetId"`
	ComponentID    string      `json:"componentId"`
	Address        addressWire `json:"address"`
	Generation     decimal     `json:"assignmentGeneration"`
	Revision       decimal     `json:"specRevision"`
	TargetsDigest  string      `json:"protectedTargetsDigest"`
}

func ordinaryBinding(p OrdinarySamplePin, scope statusevidence.Scope) ordinarySampleBinding {
	return ordinarySampleBinding{InstallationID: p.InstallationID, TargetID: p.TargetID, ComponentID: p.ComponentID,
		Address: addressWire(scope.Address), Generation: decimal(scope.AssignmentGeneration), Revision: decimal(scope.SpecRevision),
		TargetsDigest: scope.ProtectedTargetsDigest}
}

func (b ordinarySampleBinding) pin() OrdinarySamplePin {
	return OrdinarySamplePin{InstallationID: b.InstallationID, TargetID: b.TargetID, ComponentID: b.ComponentID,
		Address: store.Address(b.Address)}
}

func (b ordinarySampleBinding) scope() statusevidence.Scope {
	return statusevidence.Scope{Address: store.Address(b.Address), AssignmentGeneration: int64(b.Generation),
		SpecRevision: int64(b.Revision), ProtectedTargetsDigest: b.TargetsDigest}
}

type ordinarySampleRequest struct {
	Version    int                   `json:"version"`
	Binding    ordinarySampleBinding `json:"binding"`
	WindowID   string                `json:"windowId,omitempty"`
	ObservedAt string                `json:"observedAt,omitempty"`
}

func (r ordinarySampleRequest) valid() bool {
	if r.Version != wireVersion || !r.Binding.pin().valid() || r.Binding.Generation < 1 ||
		r.Binding.Revision < 1 || !digestPattern.MatchString(r.Binding.TargetsDigest) {
		return false
	}
	if r.WindowID == "" {
		return r.ObservedAt == ""
	}
	return jwsv1.ValidID(r.WindowID) && wholeMillisecond(parseSampleTime(r.ObservedAt))
}

type ordinarySampleReply struct {
	Version     int                   `json:"version"`
	Binding     ordinarySampleBinding `json:"binding"`
	Window      nativeSampleWindow    `json:"window"`
	ObservedAt  string                `json:"observedAt,omitempty"`
	SnapshotID  string                `json:"snapshotId,omitempty"`
	InstanceIDs []string              `json:"instanceIds,omitempty"`
}

const maxOrdinaryReadyInstances int32 = 50

func (r ordinarySampleRequest) matches(reply ordinarySampleReply, now time.Time) bool {
	window := reply.Window.window()
	if reply.Version != wireVersion || reply.Binding != r.Binding || !validNativeSampleWindow(window, now) {
		return false
	}
	if r.WindowID == "" {
		return reply.ObservedAt == "" && reply.SnapshotID == "" && len(reply.InstanceIDs) == 0
	}
	return window.ID == r.WindowID && reply.ObservedAt == r.ObservedAt &&
		validNativeSamplePoint(window, parseSampleTime(reply.ObservedAt), now) && jwsv1.ValidID(reply.SnapshotID) &&
		validNativeReadyIDs(reply.InstanceIDs, maxOrdinaryReadyInstances)
}

// OrdinarySampleClient asks an independent observer to publish one immutable
// Kubernetes observation. The controller receives only its scoped receipt.
type OrdinarySampleClient struct {
	owner   *ownerhttp.Client
	pin     OrdinarySamplePin
	timeout time.Duration
}

func NewOrdinarySampleClient(config ownerhttp.Config, pin OrdinarySamplePin) (*OrdinarySampleClient, error) {
	if !pin.valid() {
		return nil, routeledger.ErrInvalid
	}
	config.Path, config.MinTLSVersion = OrdinarySamplePath, tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxSampleBytes, maxSampleBytes
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &OrdinarySampleClient{owner: owner, pin: pin, timeout: config.Timeout}, nil
}

func (c *OrdinarySampleClient) Begin(ctx context.Context, pin OrdinarySamplePin, scope statusevidence.Scope) (rolloutsampler.Window, error) {
	input := ordinarySampleRequest{Version: wireVersion, Binding: ordinaryBinding(pin, scope)}
	reply, err := c.exchange(ctx, pin, input)
	if err != nil {
		return rolloutsampler.Window{}, err
	}
	return reply.Window.window(), nil
}

func (c *OrdinarySampleClient) Finish(ctx context.Context, pin OrdinarySamplePin, scope statusevidence.Scope,
	windowID string, observedAt time.Time,
) (rolloutsampler.Observation, error) {
	if windowID == "" || !wholeMillisecond(observedAt) || observedAt.After(time.Now()) {
		return rolloutsampler.Observation{}, routeledger.ErrInvalid
	}
	input := ordinarySampleRequest{Version: wireVersion, Binding: ordinaryBinding(pin, scope), WindowID: windowID,
		ObservedAt: observedAt.UTC().Format(routeledger.ObservationTimeLayout)}
	reply, err := c.exchange(ctx, pin, input)
	if err != nil {
		return rolloutsampler.Observation{}, err
	}
	return rolloutsampler.Observation{SnapshotID: reply.SnapshotID,
		Selection: routeledger.PoolSelection{ObservedAt: parseSampleTime(reply.ObservedAt), InstanceIDs: reply.InstanceIDs}}, nil
}

func (c *OrdinarySampleClient) exchange(ctx context.Context, pin OrdinarySamplePin, input ordinarySampleRequest) (ordinarySampleReply, error) {
	if c == nil || c.pin != pin || input.Binding.pin() != pin || !input.valid() {
		return ordinarySampleReply{}, routeledger.ErrInvalid
	}
	started := time.Now()
	phase := "begin"
	if input.WindowID != "" {
		phase = "finish"
	}
	failure := func(stage string, reason error) (ordinarySampleReply, error) {
		return ordinarySampleReply{}, fmt.Errorf("ordinary sampler %s stage=%s elapsed_ms=%d: %w",
			phase, stage, time.Since(started).Milliseconds(), reason)
	}
	// Keep an explicit context deadline so ownerhttp's sanitized transport
	// errors can still be distinguished from this RPC's deadline.
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	payload, err := json.Marshal(input)
	if err != nil {
		return failure("encode_request", ErrOrdinaryObservationUnavailable)
	}
	raw, status, err := c.owner.PostStatus(ctx, payload)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return failure("deadline", ErrOrdinaryObservationUnavailable)
	case ctx.Err() != nil:
		return failure("canceled", ErrOrdinaryObservationUnavailable)
	case errors.Is(err, ownerhttp.ErrInvalidResponse):
		return failure("invalid_response", ErrOrdinaryObservationUnavailable)
	case err != nil:
		return failure("transport", ErrOrdinaryObservationUnavailable)
	case status == http.StatusServiceUnavailable && input.WindowID == "":
		return failure("observer_unavailable", ErrOrdinaryOpeningUnavailable)
	case status == http.StatusServiceUnavailable:
		return failure("observer_unavailable", ErrOrdinaryObservationUnavailable)
	case status != http.StatusOK:
		return failure("observer_rejected", ErrOrdinaryObservationUnavailable)
	}
	var reply ordinarySampleReply
	if !decodeWire(raw, &reply) || !input.matches(reply, time.Now()) {
		return failure("invalid_response", ErrOrdinaryObservationUnavailable)
	}
	if ctx.Err() != nil {
		stage := "canceled"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			stage = "deadline"
		}
		return failure(stage, ErrOrdinaryObservationUnavailable)
	}
	return reply, nil
}

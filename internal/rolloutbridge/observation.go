// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	slotObservation    = "routeedge-slot"
	nativeObservation  = "routeedge-native-workload"
	immediateSample    = "sample"
	observationVersion = 1
	// Keep the local job within controlpull's exchange limit.
	observationTimeout = 10 * time.Second
)

type observationBinding struct {
	Version       int      `json:"version"`
	Mode          string   `json:"mode"`
	Action        string   `json:"action"`
	ProfilePin    [32]byte `json:"profilePin"`
	Nonce         string   `json:"nonce"`
	Deadline      decimal  `json:"deadlineUnixNanos"`
	RequestDigest [32]byte `json:"requestDigest"`
}

type observationTask[Request any] struct {
	Binding observationBinding `json:"binding"`
	Request Request            `json:"request"`
}

type observationResult[Response any] struct {
	Binding observationBinding `json:"binding"`
	Result  *Response          `json:"result,omitempty"`
	Invalid bool               `json:"invalid,omitempty"`
}

type observationInstruction struct {
	action   string
	deadline time.Time
}

type observationOperation[Request, Response any] struct {
	mode     string
	scope    NativeSampleScope
	pin      [32]byte
	validate func(*Request, NativeSampleScope) (observationInstruction, error)
	matches  func(Request, Response) bool
}

// NewObservationAPI authenticates RouteEdge and requests a scoped local
// observation from the separately installed controller.
func NewObservationAPI(scope NativeSampleScope, callerURI string, timeout time.Duration, native bool, pin [32]byte,
	tasks *controlpull.Queue,
) (http.Handler, error) {
	if !validObservationProfile(scope, pin) || tasks == nil {
		return nil, routeledger.ErrInvalid
	}
	if native {
		return nativeObservationOperation(scope, pin).api(callerURI, timeout, NativeSamplePath, tasks)
	}
	return slotObservationOperation(scope, pin).api(callerURI, timeout, SamplePath, tasks)
}

func validObservationProfile(scope NativeSampleScope, pin [32]byte) bool {
	return scope.valid() && pin != ([32]byte{})
}

func observationTargets(input []store.FenceTarget, fence fenceWire, routeID, slotID, evidenceID string) ([]store.FenceTarget, bool) {
	targets, digest, ok := store.CanonicalFenceTargets(input)
	if !ok || digest != fence.TargetsDigest ||
		!slices.Contains(targets, store.FenceTarget{Kind: "routes", TargetID: routeID}) ||
		!slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: slotID}) ||
		!slices.Contains(targets, store.FenceTarget{Kind: "workloads", TargetID: evidenceID}) {
		return nil, false
	}
	return targets, true
}

func (op observationOperation[Request, Response]) api(callerURI string, timeout time.Duration, path string, tasks *controlpull.Queue) (http.Handler, error) {
	return newPeerHandler(callerURI, timeout, path, maxSampleBytes, func(ctx context.Context, raw []byte) (any, error) {
		var request Request
		if !decodeWire(raw, &request) {
			return nil, routeledger.ErrInvalid
		}
		instruction, err := op.validate(&request, op.scope)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, observationTimeout)
		defer cancel()
		if !instruction.deadline.IsZero() {
			var cancelWindow context.CancelFunc
			ctx, cancelWindow = context.WithDeadline(ctx, instruction.deadline)
			defer cancelWindow()
		}
		task, err := op.newTask(ctx, instruction.action, request)
		if err != nil {
			return nil, routeledger.ErrUnavailable
		}
		payload, err := json.Marshal(task)
		if err != nil {
			return nil, routeledger.ErrUnavailable
		}
		var result observationResult[Response]
		reply, err := tasks.Exchange(ctx, payload, nil)
		if err != nil || ctx.Err() != nil || len(reply) > maxSampleBytes ||
			!decodeWire(reply, &result) || result.Binding != task.Binding {
			return nil, routeledger.ErrUnavailable
		}
		if result.Invalid && result.Result == nil {
			return nil, routeledger.ErrInvalid
		}
		if result.Invalid || result.Result == nil || !op.matches(request, *result.Result) {
			return nil, routeledger.ErrUnavailable
		}
		return result.Result, nil
	})
}

func (op observationOperation[Request, Response]) newTask(ctx context.Context, action string, request Request) (observationTask[Request], error) {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return observationTask[Request]{}, routeledger.ErrUnavailable
	}
	nonce, err := uuid.NewRandom()
	if err != nil {
		return observationTask[Request]{}, err
	}
	digest, err := op.requestDigest(request)
	if err != nil {
		return observationTask[Request]{}, err
	}
	return observationTask[Request]{Binding: observationBinding{Version: observationVersion, Mode: op.mode,
		Action: action, ProfilePin: op.pin, Nonce: nonce.String(), Deadline: decimal(deadline.UnixNano()), RequestDigest: digest},
		Request: request}, nil
}

func (op observationOperation[Request, Response]) requestDigest(request Request) ([32]byte, error) {
	// Commit to the full installed scope, including fields omitted by the
	// external slot wire, and to every field of the exact job request.
	raw, err := json.Marshal(struct {
		Scope   NativeSampleScope
		Request Request
	}{op.scope, request})
	return sha256.Sum256(raw), err
}

func (op observationOperation[Request, Response]) reconciler(run func(context.Context, Request) (Response, error)) controlpull.Handler {
	return func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		var task observationTask[Request]
		if ctx.Err() != nil || confirm != nil || !decodeWire(raw, &task) {
			return nil, controlpull.ErrUnavailable
		}
		deadline, ok := ctx.Deadline()
		binding := task.Binding
		if !ok || binding.Version != observationVersion || binding.Mode != op.mode || binding.ProfilePin != op.pin ||
			!jwsv1.ValidJTI(binding.Nonce) || deadline.UnixNano() != int64(binding.Deadline) {
			return nil, controlpull.ErrUnavailable
		}
		digest, err := op.requestDigest(task.Request)
		if err != nil || digest != binding.RequestDigest {
			return nil, controlpull.ErrUnavailable
		}
		instruction, err := op.validate(&task.Request, op.scope)
		if err != nil || instruction.action != binding.Action ||
			(!instruction.deadline.IsZero() && deadline.After(instruction.deadline)) || ctx.Err() != nil {
			return nil, controlpull.ErrUnavailable
		}
		reply, err := run(ctx, task.Request)
		if ctx.Err() != nil {
			return nil, controlpull.ErrUnavailable
		}
		result := observationResult[Response]{Binding: binding}
		switch {
		case errors.Is(err, routeledger.ErrInvalid):
			result.Invalid = true
		case err != nil || !op.matches(task.Request, reply):
			return nil, controlpull.ErrUnavailable
		default:
			result.Result = &reply
		}
		raw, err = json.Marshal(result)
		if err != nil || len(raw) > maxSampleBytes {
			return nil, controlpull.ErrUnavailable
		}
		return raw, nil
	}
}

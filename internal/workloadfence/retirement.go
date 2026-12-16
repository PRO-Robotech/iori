// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

// RetirementReader observes a reconciled scale-to-zero and an empty Pod
// inventory bracketed by exact reads of the installed Deployment.
type RetirementReader interface {
	ReadDrain(context.Context, ObjectState) (ObjectState, error)
}

// RetirementAuthority authenticates the current controller and the exact open
// episode. It is required when a read names a retirement episode.
type RetirementAuthority interface {
	AuthorizeRetirement(context.Context, Key, Pair, string, store.WorkloadRetirement) error
}

type RetirementObservation struct {
	CommandID       string
	RetiredAt       Pair
	Object          Object
	ResourceVersion string
	MeasuredAt      time.Time
	ReadAt          time.Time
}

// ObserveRetirement proves Kubernetes convergence for the exact current fence
// and trusted committed retirement, independently of the command receipt.
func (o *Owner) ObserveRetirement(ctx context.Context, request WorkRequest) (RetirementObservation, error) {
	if !request.Retire || request.Deactivate || !identityPattern.MatchString(request.ControllerIdentity) ||
		!identityPattern.MatchString(request.ComponentID) || !request.Pair.valid() || request.Pair.Revision <= 0 {
		return RetirementObservation{}, ErrInvalid
	}
	if request.Retirement != nil && (request.Retirement.ComponentID != request.ComponentID ||
		!store.ValidWorkloadRetirements([]store.WorkloadRetirement{*request.Retirement}, false, request.Pair.Revision)) {
		return RetirementObservation{}, ErrInvalid
	}
	reader, ok := o.backend.(RetirementReader)
	if !ok {
		return RetirementObservation{}, ErrUnavailable
	}
	first, err := o.read(ctx, "")
	if err != nil {
		return RetirementObservation{}, err
	}
	fence := first.Fence
	if fence == nil || fence.State != Open || fence.Pair != request.Pair ||
		fence.ControllerIdentity != request.ControllerIdentity || fence.Pending != nil || !fence.hasBarrier() {
		return RetirementObservation{}, ErrStale
	}
	if err := o.authorizeRetirement(ctx, request); err != nil {
		return RetirementObservation{}, err
	}
	command, err := o.latestInstalledCommand(ctx, *fence, request.ComponentID)
	if err != nil {
		return RetirementObservation{}, err
	}
	if !command.Patch.Workload.Retire {
		return RetirementObservation{}, ErrStale
	}
	expected, err := o.observeObject(ctx)
	if err != nil || expected.Gate != fence.Gate || expected.Command != fence.LastCommand {
		return RetirementObservation{}, ErrUnavailable
	}
	outcome, err := reader.ReadDrain(ctx, expected)
	if err != nil || outcome.Object != o.object || outcome.Gate != expected.Gate || outcome.Command != expected.Command ||
		outcome.ResourceVersion == "" || len(outcome.ResourceVersion) > 128 {
		return RetirementObservation{}, ErrUnavailable
	}
	measured := time.Now().UTC()
	if request.Retirement != nil {
		if err := o.authorizeRetirement(ctx, request); err != nil {
			return RetirementObservation{}, err
		}
	} else if err := o.authority.AuthorizeGate(ctx, OpenGate, o.key, request.Pair, request.ControllerIdentity); err != nil {
		return RetirementObservation{}, err
	}
	last, err := o.read(ctx, "")
	readAt := time.Now().UTC()
	if err != nil || last.Fence == nil || last.Fence.Sequence != fence.Sequence || last.ReadAt.Before(first.ReadAt) || readAt.Before(measured) {
		return RetirementObservation{}, ErrUnavailable
	}
	return RetirementObservation{CommandID: command.ID, RetiredAt: command.Pair, Object: outcome.Object, ResourceVersion: outcome.ResourceVersion,
		MeasuredAt: measured, ReadAt: readAt}, nil
}

func (o *Owner) authorizeRetirement(ctx context.Context, request WorkRequest) error {
	if request.Retirement != nil {
		authority, ok := o.authority.(RetirementAuthority)
		if !ok {
			return ErrUnavailable
		}
		return authority.AuthorizeRetirement(ctx, o.key, request.Pair, request.ControllerIdentity, *request.Retirement)
	}
	change, err := o.authority.LoadChange(ctx, o.key, request)
	if err != nil {
		return err
	}
	if _, _, err := NormalizeChange(change); err != nil || !change.Retire {
		return ErrDenied
	}
	return nil
}

func (o *Owner) latestInstalledCommand(ctx context.Context, fence Fence, component string) (*Command, error) {
	return latestInstalledCommand(ctx, o.journal, fence, component)
}

type installedCommandReader interface {
	LatestCommitted(context.Context, Key, int64) (*Command, error)
}

func latestInstalledCommand(ctx context.Context, journal installedCommandReader, fence Fence, component string) (*Command, error) {
	command, err := journal.LatestCommitted(ctx, fence.Key, fence.Sequence)
	if err != nil {
		return nil, err
	}
	if command == nil {
		return nil, ErrStale
	}
	if command.ComponentID != component || command.State != Committed || !command.Pair.valid() ||
		command.Pair.Generation > fence.Pair.Generation || command.Pair.Revision > fence.Pair.Revision ||
		command.Outcome == nil || command.Outcome.Object != fence.Object || command.Outcome.Command != fence.LastCommand ||
		command.Patch.Before.Object != fence.Object || command.Patch.Command != fence.LastCommand || command.Patch.Workload == nil {
		return nil, ErrUnavailable
	}
	_, digest, err := NormalizeChange(*command.Patch.Workload)
	if err != nil || digest != command.ChangeDigest {
		return nil, ErrUnavailable
	}
	return command, nil
}

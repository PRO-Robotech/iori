// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errJobCapability  = errors.New("job reconciliation requires one exact enrolled jobs owner for the component")
	errJobUnconfirmed = errors.New("protected job outcome is unconfirmed")
)

// JobOutcome carries a terminal outcome confirmed by the exact installed Job owner.
// The source identifies the original run, including when the current declaration inherits it.
type JobOutcome struct {
	Scope                                    ownercontrol.Scope
	AssignmentGeneration, SpecRevision       int64
	ProtectedTargetsDigest                   string
	ComponentID, RunKey, RunDefinitionDigest string
	SourceGeneration, SourceRevision         int64
	State, ExecutionEvidenceRef              string
	ImageDigest, RuntimeImageDigest          string
	CompletedAt                              time.Time
}

func installedJobOwners(enrollment Enrollment) (map[string]Owner, error) {
	var byComponent map[string]Owner
	for _, owner := range enrollment.Owners {
		id := owner.JobComponentID
		if id == "" {
			continue
		}
		if _, duplicate := byComponent[id]; duplicate || owner.Target.Kind != "jobs" || !componentPattern.MatchString(id) {
			return nil, errJobCapability
		}
		if byComponent == nil {
			byComponent = make(map[string]Owner)
		}
		byComponent[id] = owner
	}
	return byComponent, nil
}

// reconcileJobs runs only after the controller confirms the complete open gate vector.
// An owner reauthorizes Start and Settle against the current pair. A transport
// failure leaves the same declaration key available for exact owner replay.
func reconcileJobs(ctx context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) ([]JobOutcome, error) {
	owners, err := installedJobOwners(enrollment)
	if err != nil || len(owners) == 0 {
		return nil, err
	}
	p, normalized, err := activeRevisionSpec(target, enrollment)
	if err != nil || normalized == nil {
		return nil, err
	}
	var outcomes []JobOutcome
	var failures []error
	for _, component := range normalized.Spec.Components {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		id := component.GetComponentId()
		owner, found := owners[id]
		if !found {
			continue
		}
		if component.GetKind() != "job" || !jwsv1.ValidID(component.GetRunKey()) {
			failures = append(failures, fmt.Errorf("job %s: %w", id, errJobCapability))
			continue
		}
		image, err := spec.ParseImage(component.GetImage())
		if err != nil {
			failures = append(failures, fmt.Errorf("job %s: %w", id, errTargetChanged))
			continue
		}
		if owner.PrepareJobPlan != nil {
			if err := owner.PrepareJobPlan(ctx, proto.CloneOf(target)); err != nil {
				if component.GetDatabaseMigration() != nil {
					// The owner can settle an existing, exact run after its permit
					// becomes unusable. A failed Prepare never authorizes Start.
					outcome, settleErr := owner.settleJob(ctx, p, component.GetRunKey(), normalized.ComponentFingerprints[id], image.Digest)
					if settleErr == nil {
						outcomes = append(outcomes, outcome)
						continue
					}
					err = errors.Join(err, settleErr)
				}
				failures = append(failures, fmt.Errorf("job %s: %w: %w", id, errJobUnconfirmed, err))
				continue
			}
		}
		outcome, err := owner.reconcileJob(ctx, p, component.GetRunKey(), normalized.ComponentFingerprints[id], image.Digest)
		if err != nil {
			failures = append(failures, fmt.Errorf("job %s: %w", id, err))
			continue
		}
		outcomes = append(outcomes, outcome)
	}
	return outcomes, errors.Join(failures...)
}

func (o Owner) reconcileJob(ctx context.Context, p pair, key, definition, image string) (JobOutcome, error) {
	id := o.JobComponentID
	start := action("start", p)
	start.ComponentID, start.RunKey, start.DefinitionDigest = id, key, definition
	entry, err := ownerCall[jobEntry](ctx, o, start, "entry")
	if err != nil {
		return JobOutcome{}, fmt.Errorf("%w: %w", errJobUnconfirmed, err)
	}
	if entry.ComponentID != id || entry.RunKey != key || (entry.State != "created" && entry.State != "fenced") {
		return JobOutcome{}, errOwnerResponse
	}
	if entry.State == "fenced" {
		return JobOutcome{}, errJobUnconfirmed
	}
	return o.settleJob(ctx, p, key, definition, image)
}

func (o Owner) settleJob(ctx context.Context, p pair, key, definition, image string) (JobOutcome, error) {
	if err := ctx.Err(); err != nil {
		return JobOutcome{}, err
	}
	id := o.JobComponentID
	open := true
	settle := action("settle", p)
	settle.ComponentID, settle.RunKey, settle.Open = id, key, &open
	outcome, err := ownerCall[jobOutcome](ctx, o, settle, "outcome")
	if err != nil {
		return JobOutcome{}, fmt.Errorf("%w: %w", errJobUnconfirmed, err)
	}
	if err := ctx.Err(); err != nil {
		return JobOutcome{}, err
	}
	completedAt, valid := outcome.validate(p, id, key)
	if !valid || outcome.RunDefinitionDigest != definition || outcome.ImageDigest != image {
		return JobOutcome{}, errOwnerResponse
	}
	return JobOutcome{
		Scope: o.Scope, AssignmentGeneration: p.Generation, SpecRevision: p.Revision, ProtectedTargetsDigest: p.Digest,
		ComponentID: id, RunKey: key, RunDefinitionDigest: definition, SourceGeneration: outcome.SourceGeneration,
		SourceRevision: outcome.SourceRevision, State: outcome.State, ExecutionEvidenceRef: outcome.ExecutionEvidenceRef,
		ImageDigest: image, RuntimeImageDigest: outcome.RuntimeImageDigest, CompletedAt: completedAt,
	}, nil
}

func (o jobOutcome) validate(p pair, componentID, key string) (time.Time, bool) {
	completedAt, validTime := parseOwnerTime(o.CompletedAt)
	return completedAt, validTime && o.ComponentID == componentID && o.RunKey == key &&
		o.SourceGeneration > 0 && o.SourceGeneration <= p.Generation &&
		o.SourceRevision > 0 && o.SourceRevision <= p.Revision &&
		(o.State == "succeeded" || o.State == "failed") && digestPattern.MatchString(o.RunDefinitionDigest) &&
		digestPattern.MatchString(o.ImageDigest) && digestPattern.MatchString(o.RuntimeImageDigest) && jwsv1.ValidID(o.ExecutionEvidenceRef)
}

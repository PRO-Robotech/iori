// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (c *Controller) reportObservations(ctx context.Context, enrollment Enrollment, active snapshot, outcomes []JobOutcome) error {
	if enrollment.StatusReporter == nil {
		return nil
	}
	fresh, err := c.readSameActiveRevision(ctx, enrollment, active)
	if err != nil {
		return err
	}
	at := c.now().UTC().Truncate(time.Millisecond)
	var web *ioriv1.ComponentObservation
	var routedErr error
	if enrollment.RoutedStatus != nil {
		if _, attempted, err := c.journal.reportStatus(ctx, enrollment.StatusReporter, enrollment, fresh, nil, c.now()); attempted || err != nil {
			return err
		}
		at, web, routedErr = enrollment.RoutedStatus.collect(ctx, fresh.target, enrollment)
		if routedErr != nil {
			// A failed Job is already terminal for this pair. Keep web
			// pending without active-destination or Ready claims.
			if !slices.ContainsFunc(outcomes, func(job JobOutcome) bool { return job.State == "failed" }) {
				return routedErr
			}
			at, web = c.now().UTC().Truncate(time.Millisecond), nil
		} else if web.GetKind() != "web" || web.GetComponentId() != enrollment.RoutedBootstrap.ComponentID {
			return errOwnerResponse
		}
		fresh, err = c.readSameActiveRevision(ctx, enrollment, fresh)
		if err != nil {
			return err
		}
	}
	var report *ioriv1.StatusReport
	if len(outcomes) > 0 || web != nil {
		report, err = jobObservation(fresh.target, enrollment, outcomes, at)
		if err != nil {
			return err
		}
	}
	if web != nil {
		index := slices.IndexFunc(report.Components, func(row *ioriv1.ComponentObservation) bool {
			return row.GetComponentId() == web.GetComponentId() && row.GetKind() == "web"
		})
		if index < 0 {
			return errTargetChanged
		}
		report.Components[index] = web
	}
	// A nil candidate still allows replay of a durable report. When we do
	// have a candidate, the journal retries any prior exact intent first.
	_, _, err = c.journal.reportStatus(ctx, enrollment.StatusReporter, enrollment, fresh, report, c.now())
	return errors.Join(routedErr, err)
}

func jobObservation(target *ioriv1.ControllerTarget, enrollment Enrollment, outcomes []JobOutcome, observedAt time.Time) (*ioriv1.StatusReport, error) {
	p, normalized, err := activeRevisionSpec(target, enrollment)
	if err != nil {
		return nil, err
	}
	if normalized == nil {
		return nil, errTargetChanged
	}
	owners, err := installedJobOwners(enrollment)
	if err != nil {
		return nil, err
	}
	byComponent := make(map[string]JobOutcome, len(outcomes))
	for _, outcome := range outcomes {
		owner, found := owners[outcome.ComponentID]
		if !found || owner.Scope != outcome.Scope || outcome.AssignmentGeneration != p.Generation ||
			outcome.SpecRevision != p.Revision || outcome.ProtectedTargetsDigest != p.Digest {
			return nil, errOwnerResponse
		}
		if _, duplicate := byComponent[outcome.ComponentID]; duplicate {
			return nil, errOwnerResponse
		}
		byComponent[outcome.ComponentID] = outcome
	}

	report := &ioriv1.StatusReport{AssignmentGeneration: p.Generation, SpecRevision: p.Revision,
		ObservedAt: timestamppb.New(observedAt), Components: make([]*ioriv1.ComponentObservation, 0, len(normalized.Spec.GetComponents()))}
	for _, component := range normalized.Spec.GetComponents() {
		id, kind := component.GetComponentId(), component.GetKind()
		row := &ioriv1.ComponentObservation{ComponentId: id, Kind: kind, State: "pending"}
		if kind == "job" {
			row.RunKey = proto.String(component.GetRunKey())
			row.RunDefinitionDigest = proto.String(normalized.ComponentFingerprints[id])
			if outcome, confirmed := byComponent[id]; confirmed {
				if outcome.RunKey != row.GetRunKey() || outcome.RunDefinitionDigest != row.GetRunDefinitionDigest() ||
					outcome.CompletedAt.IsZero() || outcome.CompletedAt.After(observedAt) || outcome.CompletedAt.Nanosecond()%int(time.Millisecond) != 0 {
					return nil, errOwnerResponse
				}
				row.State = outcome.State
				row.ImageDigest = proto.String(outcome.ImageDigest)
				row.RuntimeImageDigest = proto.String(outcome.RuntimeImageDigest)
				row.ExecutionEvidenceRef = proto.String(outcome.ExecutionEvidenceRef)
				row.CompletedAt = timestamppb.New(outcome.CompletedAt)
				delete(byComponent, id)
			}
		}
		report.Components = append(report.Components, row)
	}
	if len(byComponent) != 0 {
		return nil, errOwnerResponse
	}
	return report, nil
}

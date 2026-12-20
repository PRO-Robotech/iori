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

	"github.com/PRO-Robotech/iori/internal/effectreadback"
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
	hasWorkloadStatus := enrollment.RoutedStatus != nil || len(enrollment.OrdinaryStatus) > 0 || enrollment.installationInitialWorkload
	if hasWorkloadStatus {
		_, progress, replayErr := c.journal.reportStatus(ctx, enrollment.StatusReporter, enrollment, fresh, nil, c.now)
		if progress == statusResample {
			// The replay resolved a stale report. Recheck the active target
			// before opening a new measurement, including after a refusal.
			fresh, err = c.readSameActiveRevision(ctx, enrollment, fresh)
			if err != nil {
				return err
			}
		} else if progress == statusSent || replayErr != nil {
			return replayErr
		}
	}
	var profileErr error
	if enrollment.installationStatus != nil {
		var profile OrdinaryStatusProfile
		profile, profileErr = c.installationStatusProfile(enrollment, fresh.pair)
		if profileErr == nil {
			enrollment.OrdinaryStatus = []OrdinaryStatusProfile{profile}
		}
	}
	var observationStarted time.Time
	if enrollment.installationTiming != nil {
		observationStarted = time.Now()
	}
	at, workloads, ready, observationErr := c.collectWorkloadRows(ctx, enrollment, fresh.target)
	if timing := enrollment.installationTiming; timing != nil {
		timing.observation = time.Since(observationStarted)
	}
	observationErr = errors.Join(profileErr, observationErr)
	if err := ctx.Err(); err != nil {
		return err
	}
	if at.IsZero() && observationErr != nil {
		// Preserve terminal Job failure even when routed collection failed.
		if !slices.ContainsFunc(outcomes, func(job JobOutcome) bool { return job.State == "failed" }) {
			return observationErr
		}
		at, workloads = c.now().UTC().Truncate(time.Millisecond), nil
	}
	if hasWorkloadStatus {
		fresh, err = c.readSameActiveRevision(ctx, enrollment, fresh)
		if err != nil {
			return err
		}
	}
	var report *ioriv1.StatusReport
	if len(outcomes) > 0 || len(workloads) > 0 || len(enrollment.OrdinaryStatus) > 0 || enrollment.installationInitialWorkload {
		report, err = jobObservation(fresh.target, enrollment, outcomes, at)
		if err != nil {
			return err
		}
	}
	for _, workload := range workloads {
		index := slices.IndexFunc(report.Components, func(row *ioriv1.ComponentObservation) bool {
			return row.GetComponentId() == workload.GetComponentId() && row.GetKind() == workload.GetKind()
		})
		if index < 0 {
			return errTargetChanged
		}
		report.Components[index] = workload
	}
	if enrollment.installationInitialWorkload && len(workloads) == 0 {
		report.Diagnostics = []*ioriv1.Diagnostic{{
			ComponentId: proto.String(enrollment.Owners[0].OrdinaryWorkloadComponentID),
			Code:        "CAUSE_UNKNOWN", Stage: "verify_instances", Source: "controller", NextAction: "wait_for_reconciliation",
		}}
	}
	// A nil candidate still allows replay of a durable report. When we do
	// have a candidate, the journal retries any prior exact intent first.
	receipt, progress, err := c.journal.reportStatus(ctx, enrollment.StatusReporter, enrollment, fresh, report, c.now)
	if err == nil && observationErr == nil && receipt != nil && progress == statusSent {
		err = c.reconcileInstallationHTTPS(ctx, enrollment, fresh, at, workloads, ready)
	}
	return errors.Join(observationErr, err)
}

func (c *Controller) collectWorkloadRows(ctx context.Context, enrollment Enrollment,
	target *ioriv1.ControllerTarget,
) (time.Time, []*ioriv1.ComponentObservation, *effectreadback.WorkloadSnapshot, error) {
	components := target.GetCurrent().GetSpec().GetComponents()
	if len(components) == 1 && components[0].GetSuspended() {
		at, row, err := c.collectSuspension(ctx, enrollment, target, components[0])
		return at, []*ioriv1.ComponentObservation{row}, nil, err
	}
	captures, beginErr := beginOrdinaryStatus(ctx, enrollment, target, c.now)
	at := c.now().UTC().Truncate(time.Millisecond)
	for _, capture := range captures {
		if capture.window.NotBefore.After(at) {
			at = capture.window.NotBefore.UTC()
		}
	}
	var rows []*ioriv1.ComponentObservation
	var routedErr error
	if enrollment.RoutedStatus != nil {
		point, web, err := enrollment.RoutedStatus.collect(ctx, target, enrollment)
		if err == nil && (web.GetKind() != "web" || web.GetComponentId() != enrollment.RoutedBootstrap.ComponentID) {
			err = errOwnerResponse
		}
		if err == nil {
			at, rows = point, append(rows, web)
		} else if len(enrollment.OrdinaryStatus) == 0 {
			return time.Time{}, nil, nil, err
		} else {
			routedErr = err
		}
	}
	if len(captures) == 0 {
		return at, rows, nil, errors.Join(beginErr, routedErr)
	}
	// All workload claims in a report must resolve at this single point,
	// including the routed HTTPS capture when it is configured.
	if delay := at.Sub(c.now()); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return time.Time{}, nil, nil, ctx.Err()
		case <-timer.C:
		}
	}
	ordinary, finishErr := finishOrdinaryStatus(ctx, captures, at, c.now)
	var ready *effectreadback.WorkloadSnapshot
	if enrollment.installationManagedHTTPS != nil && len(captures) == 1 {
		ready = captures[0].ready
	}
	return at, append(rows, ordinary...), ready, errors.Join(beginErr, routedErr, finishErr)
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errOrdinaryStatusEvidence = errors.New("ordinary status requires matching protected native workload evidence")

// OrdinaryStatusProfile pins the Deployment and the independent observer and
// immutable snapshot reader for one ordinary workload component.
type OrdinaryStatusProfile struct {
	ComponentID, EvidenceTargetID          string
	ClusterID, NamespaceUID, DeploymentUID string
	Observer                               OrdinaryStatusObserver
	Readback                               rolloutsampler.RuntimeReader
}

// OrdinaryStatusObserver opens native observation windows and publishes a
// closing snapshot at the controller's chosen point inside those windows.
type OrdinaryStatusObserver interface {
	BeginOrdinary(context.Context, OrdinaryStatusQuery) (OrdinaryStatusWindow, error)
	FinishOrdinary(context.Context, OrdinaryStatusQuery, string, time.Time) (OrdinaryStatusReceipt, error)
}

// OrdinaryStatusQuery identifies one observed component in an active revision.
type OrdinaryStatusQuery struct {
	InstallationID        string
	Scope                 statusevidence.Scope
	TargetID, ComponentID string
}

// OrdinaryStatusWindow carries the independently measured opening bound.
type OrdinaryStatusWindow struct {
	OrdinaryStatusQuery
	ID                   string
	NotBefore, ExpiresAt time.Time
}

// OrdinaryStatusReceipt selects a published snapshot for exact-point readback.
type OrdinaryStatusReceipt struct {
	OrdinaryStatusQuery
	SnapshotID  string
	ObservedAt  time.Time
	InstanceIDs []string
}

func validateOrdinaryStatusEnrollment(enrollment Enrollment) error {
	seen := make(map[string]bool, len(enrollment.OrdinaryStatus))
	for _, profile := range enrollment.OrdinaryStatus {
		evidence := ownerIndex(enrollment, "workloads", profile.EvidenceTargetID)
		workload := slices.IndexFunc(enrollment.Owners, func(owner Owner) bool {
			return owner.OrdinaryWorkloadComponentID == profile.ComponentID
		})
		if enrollment.StatusReporter == nil || profile.Observer == nil || profile.Readback == nil ||
			!componentPattern.MatchString(profile.ComponentID) || seen[profile.ComponentID] ||
			evidence < 0 || workload < 0 || enrollment.Owners[evidence].InstallationID != enrollment.Owners[workload].InstallationID ||
			!jwsv1.ValidID(profile.ClusterID) || !jwsv1.ValidID(profile.NamespaceUID) || !jwsv1.ValidID(profile.DeploymentUID) ||
			(enrollment.RoutedBootstrap != nil && enrollment.RoutedBootstrap.ComponentID == profile.ComponentID) {
			return errOrdinaryStatusEvidence
		}
		seen[profile.ComponentID] = true
	}
	return nil
}

type ordinaryStatusCapture struct {
	profile     OrdinaryStatusProfile
	component   *ioriv1.ComponentSpec
	fingerprint string
	query       OrdinaryStatusQuery
	window      OrdinaryStatusWindow
	ready       *effectreadback.WorkloadSnapshot
}

func beginOrdinaryStatus(ctx context.Context, enrollment Enrollment, target *ioriv1.ControllerTarget, now func() time.Time) ([]ordinaryStatusCapture, error) {
	if len(enrollment.OrdinaryStatus) == 0 {
		return nil, nil
	}
	p, selected, err := selectOrdinaryWorkloads(target, enrollment)
	if err != nil {
		return nil, err
	}
	captures := make([]ordinaryStatusCapture, 0, len(enrollment.OrdinaryStatus))
	for _, workload := range selected {
		id := workload.owner.OrdinaryWorkloadComponentID
		index := slices.IndexFunc(enrollment.OrdinaryStatus, func(profile OrdinaryStatusProfile) bool {
			return profile.ComponentID == id
		})
		if index < 0 {
			continue
		}
		profile := enrollment.OrdinaryStatus[index]
		captures = append(captures, ordinaryStatusCapture{
			profile: profile, component: workload.component, fingerprint: workload.fingerprint,
			query: OrdinaryStatusQuery{
				InstallationID: workload.owner.InstallationID, TargetID: profile.EvidenceTargetID, ComponentID: id,
				Scope: statusevidence.Scope{Address: store.Address(enrollment.Address), AssignmentGeneration: p.Generation,
					SpecRevision: p.Revision, ProtectedTargetsDigest: p.Digest},
			},
		})
	}
	results := make([]error, len(captures))
	var group errgroup.Group
	group.SetLimit(4)
	for i := range captures {
		group.Go(func() error {
			results[i] = captures[i].begin(ctx, now)
			return nil
		})
	}
	_ = group.Wait()
	return slices.DeleteFunc(captures, func(c ordinaryStatusCapture) bool { return c.window.ID == "" }), errors.Join(results...)
}

func (c *ordinaryStatusCapture) begin(ctx context.Context, now func() time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	started := now()
	window, err := c.profile.Observer.BeginOrdinary(ctx, c.query)
	if err != nil {
		return fmt.Errorf("begin ordinary observation for %s: %w", c.query.ComponentID, err)
	}
	finished := now()
	if window.OrdinaryStatusQuery != c.query || !jwsv1.ValidID(window.ID) ||
		!validOrdinaryPoint(window.NotBefore) || window.NotBefore.Before(started.Add(-statusevidence.MaxFutureSkew)) ||
		window.NotBefore.After(finished.Add(statusevidence.MaxFutureSkew)) ||
		!window.NotBefore.Before(window.ExpiresAt) || !finished.Before(window.ExpiresAt) ||
		window.ExpiresAt.After(window.NotBefore.Add(workloadobservation.SnapshotWindowLifetime)) {
		return errOrdinaryStatusEvidence
	}
	c.window = window
	return nil
}

func validOrdinaryPoint(at time.Time) bool {
	return at.Unix() > 0 && at.UTC().Year() <= 9999 && at.Nanosecond()%int(time.Millisecond) == 0
}

func finishOrdinaryStatus(ctx context.Context, captures []ordinaryStatusCapture, at time.Time, now func() time.Time) ([]*ioriv1.ComponentObservation, error) {
	rows := make([]*ioriv1.ComponentObservation, len(captures))
	results := make([]error, len(captures))
	var group errgroup.Group
	group.SetLimit(4)
	for i := range captures {
		group.Go(func() error {
			capture := &captures[i]
			if at.Before(capture.window.NotBefore) || !at.Before(capture.window.ExpiresAt) || !now().Before(capture.window.ExpiresAt) {
				results[i] = errOrdinaryStatusEvidence
				return nil
			}
			windowCtx, cancel := context.WithDeadline(ctx, capture.window.ExpiresAt)
			defer cancel()
			rows[i], results[i] = capture.finish(windowCtx, at, now)
			return nil
		})
	}
	_ = group.Wait()
	return slices.DeleteFunc(rows, func(row *ioriv1.ComponentObservation) bool { return row == nil }), errors.Join(results...)
}

func (c *ordinaryStatusCapture) finish(ctx context.Context, at time.Time, now func() time.Time) (*ioriv1.ComponentObservation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	receipt, err := c.profile.Observer.FinishOrdinary(ctx, c.query, c.window.ID, at)
	if err != nil {
		return nil, fmt.Errorf("finish ordinary observation for %s: %w", c.query.ComponentID, err)
	}
	if receipt.OrdinaryStatusQuery != c.query || !receipt.ObservedAt.Equal(at) ||
		!jwsv1.ValidID(receipt.SnapshotID) || len(receipt.InstanceIDs) > int(c.component.GetReplicas()) {
		return nil, errOrdinaryStatusEvidence
	}
	selection, err := effectreadback.CanonicalWorkloadSelection(effectreadback.WorkloadSelection{
		InstallationID: c.query.InstallationID, Scope: c.query.Scope, TargetID: c.query.TargetID,
		ComponentID: c.query.ComponentID, InstanceIDs: receipt.InstanceIDs,
	})
	if err != nil {
		return nil, errOrdinaryStatusEvidence
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	query := effectreadback.WorkloadSnapshotQuery{WorkloadSelection: selection, ObservedAt: at}
	query.InstanceIDs = slices.Clone(selection.InstanceIDs)
	snapshot, err := c.profile.Readback.ReadWorkloadSnapshot(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("read ordinary snapshot for %s: %w", c.query.ComponentID, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if snapshot == nil || snapshot.SnapshotID != receipt.SnapshotID ||
		!snapshot.ValidFrom.Equal(at) || !snapshot.ValidThrough.Equal(at) ||
		!snapshot.MeasuredAt.Before(c.window.ExpiresAt) || snapshot.MeasuredAt.After(now().Add(statusevidence.MaxFutureSkew)) {
		return nil, errOrdinaryStatusEvidence
	}
	canonical, err := effectreadback.CanonicalWorkloadSnapshot(*snapshot)
	if err != nil || canonical.Scope != selection.Scope || canonical.InstallationID != selection.InstallationID ||
		canonical.TargetID != selection.TargetID || canonical.ComponentID != selection.ComponentID ||
		!slices.Equal(canonical.InstanceIDs, selection.InstanceIDs) {
		return nil, errOrdinaryStatusEvidence
	}
	instances, slotEpoch, err := canonical.InstanceEvidence()
	if err != nil || slotEpoch != 0 || len(instances) == 0 {
		return nil, errOrdinaryStatusEvidence
	}
	image, err := spec.ParseImage(c.component.GetImage())
	if err != nil {
		return nil, errOrdinaryStatusEvidence
	}
	row := &ioriv1.ComponentObservation{ComponentId: c.query.ComponentID, Kind: c.component.GetKind(), State: "pending"}
	for _, instance := range instances {
		if !instance.Ready || instance.WorkloadUID != c.profile.DeploymentUID ||
			instance.Backend.ClusterID != c.profile.ClusterID || instance.Backend.NamespaceUID != c.profile.NamespaceUID ||
			instance.Generation != c.query.Scope.AssignmentGeneration || instance.Revision != c.query.Scope.SpecRevision ||
			instance.ImageDigest != image.Digest || instance.AppliedFingerprint != c.fingerprint ||
			instance.ProfileID == "" || instance.ProfileID != instances[0].ProfileID || instance.LaunchPlanDigest != instances[0].LaunchPlanDigest ||
			!statusevidence.ValidRuntimeImage(image.Digest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			!statusevidence.MatchesBindings(c.component.GetBindings(), instance.Bindings) {
			return nil, errOrdinaryStatusEvidence
		}
		row.ReadyInstances = append(row.ReadyInstances, workloadInstanceClaim(instance))
	}
	if len(instances) == int(c.component.GetReplicas()) {
		row.State = "ready"
		c.ready = &canonical
	}
	return row, nil
}

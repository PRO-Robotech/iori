// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type WorkloadUsageRepository interface {
	ReadWorkloadUsageStatus(context.Context, store.Address, time.Time) (store.RevisionStatusState, error)
}

type WorkloadUsageReader interface {
	Read(context.Context, workloadusage.Selection) (map[string]workloadusage.PodMeasurement, error)
}

type workloadUsage struct {
	repo    WorkloadUsageRepository
	reader  WorkloadUsageReader
	cluster string
}

func (s *Service) WithWorkloadUsage(repo WorkloadUsageRepository, reader WorkloadUsageReader, cluster string) (*Service, error) {
	if repo == nil || reader == nil || !jwsv1.ValidID(cluster) {
		return nil, errors.New("workload usage requires a verified status repository and installed metrics source")
	}
	enabled := *s
	enabled.workloadUsage = &workloadUsage{repo: repo, reader: reader, cluster: cluster}
	return &enabled, nil
}

func (s *Service) ReadWorkloadUsage(ctx context.Context, id string, includeIO bool) (contract.Snapshot, error) {
	if !s.StatusEnabled() {
		return contract.Snapshot{}, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return contract.Snapshot{}, err
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, id, readRevisionStatus)
	if err != nil {
		return contract.Snapshot{}, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return contract.Snapshot{}, err
	}

	snapshot, proofDeadline, readErr := s.readWorkloadUsage(ctx, address, includeIO)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readRevisionStatus, readEnvironment); err != nil {
		return contract.Snapshot{}, err
	}
	if readErr != nil {
		return contract.Snapshot{}, readErr
	}
	if !proofDeadline.IsZero() {
		now := time.Now().UTC()
		if !now.Before(proofDeadline) {
			return contract.Snapshot{}, apierror.Dependency()
		}
		snapshot.EvaluatedAt = now.Truncate(time.Millisecond)
	}
	if !snapshot.Valid(id) {
		return contract.Snapshot{}, apierror.Dependency()
	}
	return snapshot, nil
}

// readWorkloadUsage returns an expiry for any result that queried live usage.
// Both ownership reports must still be fresh after rechecking user access.
func (s *Service) readWorkloadUsage(ctx context.Context, address store.Address, includeIO bool) (contract.Snapshot, time.Time, error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	source := s.workloadUsage
	read := func() (store.RevisionStatusState, error) {
		if source == nil {
			return s.statusReads.ReadRevisionStatus(ctx, address, 0, now)
		}
		return source.repo.ReadWorkloadUsageStatus(ctx, address, now)
	}
	state, err := read()
	if err != nil {
		return contract.Snapshot{}, time.Time{}, storageError(err)
	}
	now = time.Now().UTC().Truncate(time.Millisecond)
	desired := assignmentRevision(state.Assignment)
	if state.Assignment.Address != address || (state.Target == nil && desired != 0) ||
		(state.Target != nil && state.Target.Revision != desired) {
		return contract.Snapshot{}, time.Time{}, apierror.Dependency()
	}
	view := contract.Snapshot{
		Address: contract.Address{AccountID: address.AccountID, ProjectID: address.ProjectID,
			ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID},
		Revision: desired, EvaluatedAt: now, Components: []contract.Component{},
	}
	if state.Target == nil {
		return view, time.Time{}, nil
	}
	saved, err := snapshotMessage(state.Target)
	if err != nil {
		return contract.Snapshot{}, time.Time{}, err
	}
	latest, active := state.Assignment.Latest, state.Assignment.Active
	plan := "outdated"
	if source != nil && latest != nil && sameStatusAssignment(latest, active) && s.statuses != nil {
		if plan, err = s.assignmentPlanState(ctx, state.Assignment); err != nil {
			return contract.Snapshot{}, time.Time{}, err
		}
	}
	status, err := projectRevisionStatus(state, plan, now)
	if err != nil {
		return contract.Snapshot{}, time.Time{}, err
	}
	components := saved.GetSpec().GetComponents()
	if len(components) == 0 || len(components) > contract.MaxComponents {
		return contract.Snapshot{}, time.Time{}, apierror.Dependency()
	}
	byComponent := make(map[string]*ioriv1.ComponentStatus, len(components))
	observation := status.GetLastObservation()
	fresh := observation != nil && latest != nil && observation.GetAssignmentGeneration() == latest.Generation &&
		!observation.GetObservedAt().AsTime().After(now) &&
		now.Before(observation.GetObservedAt().AsTime().Add(statusFreshness))
	if fresh {
		for _, item := range observation.GetComponents() {
			byComponent[item.GetComponentId()] = item
		}
	}
	for _, component := range components {
		row := contract.Component{ID: component.GetComponentId(), Kind: component.GetKind(), State: "unknown", Status: contract.AwaitingOwner}
		if item := byComponent[row.ID]; item != nil && item.GetKind() == row.Kind {
			at := observation.GetObservedAt().AsTime()
			row.State, row.ObservedAt = item.GetState(), &at
		}
		switch {
		case row.Kind == "job":
			row.Status = contract.UnsupportedKind
		case row.State == "suspended":
			row.Status = contract.Suspended
		case source == nil:
			row.Status = contract.SourceDisabled
		case latest == nil:
			row.Status = contract.Unassigned
		case active != nil && plan != "usable":
			row.Status = contract.OwnerChanged
		}
		if includeIO {
			status := contract.NoSamples
			if source == nil {
				status = contract.SourceDisabled
			}
			row.Network = &contract.NetworkUsage{Status: status}
			row.BlockIO = &contract.BlockIOUsage{Status: status}
		}
		view.Components = append(view.Components, row)
	}
	slices.SortFunc(view.Components, func(a, b contract.Component) int { return strings.Compare(a.ID, b.ID) })
	var proofDeadline time.Time
	if source != nil && fresh && plan == "usable" && status.GetContradictingObservation() == nil && state.Usage != nil {
		queried, err := source.measure(ctx, &view, state, includeIO)
		if err != nil {
			return contract.Snapshot{}, time.Time{}, err
		}
		if queried {
			current, err := read()
			if err != nil {
				return contract.Snapshot{}, time.Time{}, storageError(err)
			}
			if !sameAssignmentPlanBasis(state.Assignment, current.Assignment) || current.Last == nil ||
				current.Last.OperationID != state.Last.OperationID || current.Usage == nil || current.Usage.Previous == nil ||
				current.Usage.Previous.OperationID != state.Usage.Previous.OperationID ||
				statusContradicts(current.Contradiction, current.LastVerified, current.Last, time.Now()) {
				return contract.Snapshot{}, time.Time{}, apierror.Dependency()
			}
			plan, err := s.assignmentPlanState(ctx, current.Assignment)
			if err != nil {
				return contract.Snapshot{}, time.Time{}, err
			}
			if plan != "usable" {
				return contract.Snapshot{}, time.Time{}, apierror.Dependency()
			}
			proofDeadline = state.Usage.Previous.ObservedAt.Add(contract.Freshness)
		}
	}
	return view, proofDeadline, nil
}

func (source *workloadUsage) measure(ctx context.Context, view *contract.Snapshot, state store.RevisionStatusState, includeIO bool) (bool, error) {
	last, earlier := state.Last, state.Usage.Previous
	if earlier == nil || last == nil || state.Target == nil || earlier.ObservedAt.Before(state.Target.CreatedAt) ||
		!view.EvaluatedAt.Before(earlier.ObservedAt.Add(contract.Freshness)) || !earlier.ObservedAt.Before(last.ObservedAt) ||
		earlier.Revision != view.Revision || earlier.Generation != last.Generation ||
		earlier.Result != store.ResultAccepted || last.Result != store.ResultAccepted {
		return false, nil
	}
	current, err := usageCohortsByComponent(state.Usage.LatestCohorts)
	if err != nil {
		return false, err
	}
	previous, err := usageCohortsByComponent(state.Usage.PreviousCohorts)
	if err != nil {
		return false, err
	}
	q := workloadusage.Selection{ClusterID: source.cluster, Start: earlier.ObservedAt, End: last.ObservedAt, IncludeIO: includeIO}
	for i := range view.Components {
		row := &view.Components[i]
		if row.State != "ready" || row.Status != contract.AwaitingOwner {
			continue
		}
		pods, prior := current[row.ID], previous[row.ID]
		switch {
		case len(pods.PodUIDs) == 0 || len(prior.PodUIDs) == 0:
			continue
		case pods.ClusterID != source.cluster:
			row.Status = contract.SourceDisabled
		case pods.ClusterID != prior.ClusterID || !slices.Equal(pods.PodUIDs, prior.PodUIDs):
			row.Status = contract.OwnerChanged
		default:
			row.Status = contract.NoSamples
			q.PodUIDs = append(q.PodUIDs, pods.PodUIDs...)
		}
	}
	slices.Sort(q.PodUIDs)
	if len(q.PodUIDs) == 0 {
		return false, nil
	}
	if !q.Valid(view.EvaluatedAt) {
		return false, apierror.Dependency()
	}
	points, readErr := source.reader.Read(ctx, q)
	for i := range view.Components {
		row := &view.Components[i]
		if row.Status != contract.NoSamples {
			continue
		}
		if readErr != nil {
			row.Status = contract.SourceOffline
			if includeIO {
				row.Network.Status, row.BlockIO.Status = contract.SourceOffline, contract.SourceOffline
			}
			continue
		}
		pods := current[row.ID].PodUIDs
		if measurement := summarizeUsage(points, pods, q, view.EvaluatedAt); measurement != nil {
			row.Status, row.Usage = contract.Available, measurement
			if includeIO {
				row.Network, row.BlockIO = summarizeWorkloadIO(points, pods)
			}
		}
	}
	return true, nil
}

func usageCohortsByComponent(items []contract.Cohort) (map[string]contract.Cohort, error) {
	result := make(map[string]contract.Cohort, len(items))
	seen := make(map[string]struct{})
	for _, item := range items {
		if !item.Valid() || result[item.ComponentID].ComponentID != "" {
			return nil, apierror.Dependency()
		}
		for _, uid := range item.PodUIDs {
			key := item.ClusterID + "/" + uid
			if _, duplicate := seen[key]; duplicate {
				return nil, apierror.Dependency()
			}
			seen[key] = struct{}{}
		}
		result[item.ComponentID] = item
	}
	return result, nil
}

func summarizeUsage(points map[string]workloadusage.PodMeasurement, pods []string, q workloadusage.Selection, now time.Time) *contract.Measurement {
	var cpu float64
	var memory uint64
	var first, last, earliestThrough time.Time
	for _, uid := range pods {
		point, found := points[uid]
		if !found || point.From.Before(q.Start) || point.Through.After(q.End) || !point.Through.After(point.From) ||
			now.Sub(point.Through) > contract.Freshness {
			return nil
		}
		if first.IsZero() || point.From.Before(first) {
			first = point.From
		}
		if earliestThrough.IsZero() || point.Through.Before(earliestThrough) {
			earliestThrough = point.Through
		}
		if point.Through.After(last) {
			last = point.Through
		}
		cpu += point.CPUMillicores
		memory += point.MemoryBytes
	}
	if last.Sub(earliestThrough) > 15*time.Second {
		return nil
	}
	return &contract.Measurement{CPUMillicores: &cpu, MemoryWorkingSetBytes: &memory, PodCount: len(pods),
		SampledFrom: first, SampledThrough: last}
}

func summarizeWorkloadIO(points map[string]workloadusage.PodMeasurement, pods []string) (*contract.NetworkUsage, *contract.BlockIOUsage) {
	status := contract.NoSamples
	var network workloadusage.NetworkRates
	var block workloadusage.BlockIORates
	var networkCount, blockCount int
	for _, uid := range pods {
		point := points[uid]
		if point.IOStatus == contract.SourceDisabled || point.IOStatus == contract.SourceOffline {
			status = point.IOStatus
		}
		if point.Network != nil {
			network.Receive += point.Network.Receive
			network.Transmit += point.Network.Transmit
			networkCount++
		}
		if point.BlockIO != nil {
			block.Read += point.BlockIO.Read
			block.Write += point.BlockIO.Write
			blockCount++
		}
	}
	netUsage := &contract.NetworkUsage{Status: status}
	blockUsage := &contract.BlockIOUsage{Status: status}
	if networkCount == len(pods) && networkCount != 0 {
		netUsage.Status, netUsage.ReceiveBytesPerSecond, netUsage.TransmitBytesPerSecond = contract.Available, &network.Receive, &network.Transmit
	}
	if blockCount == len(pods) && blockCount != 0 {
		blockUsage.Status, blockUsage.ReadBytesPerSecond, blockUsage.WriteBytesPerSecond = contract.Available, &block.Read, &block.Write
	}
	return netUsage, blockUsage
}

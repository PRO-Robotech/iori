// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxDiagnostics = 32
	Freshness      = 120 * time.Second
)

type componentConfig struct {
	spec        *ioriv1.ComponentSpec
	imageDigest string
	fingerprint string
}

type routeRef struct{ id, version string }

func refOf(ref *ioriv1.ExternalRef) routeRef {
	return routeRef{ref.GetId(), ref.GetVersion()}
}

type work struct {
	field                           string
	input                           *ioriv1.ComponentObservation
	spec                            componentConfig
	instances, route, job, previous string
}

type retirement struct {
	field string
	input *ioriv1.RouteRetirementObservation
	item  string
}

type evaluator struct {
	query      Query
	report     *ioriv1.StatusReport
	observedAt time.Time
	request    ReadRequest
	rows       map[string]ReadEvidence
	fields     map[string]string
	configs    map[int64]map[string]componentConfig
}

// Evaluate first validates the report's bounded shape, then independently reads
// each claimed fact. The result is a projection of the verified facts in this
// one report. The caller checks authorization, sequences and retirement
// settlement under its own transaction.
func Evaluate(ctx context.Context, authority Authority, query Query, report *ioriv1.StatusReport) (Result, error) {
	if err := ValidateHeader(report, query.Now); err != nil {
		return Result{}, err
	}
	configuration, err := snapshotConfig(query.Spec, report.GetSpecRevision())
	if err != nil {
		return Result{}, err
	}
	if created := query.Spec.GetCreatedAt(); created != nil &&
		report.GetObservedAt().AsTime().Before(created.AsTime().Truncate(time.Millisecond)) {
		return Result{}, invalid("/report/observedAt", "observation precedes the saved declaration")
	}
	e := evaluator{
		query: query, report: report, observedAt: report.GetObservedAt().AsTime(),
		fields: make(map[string]string), configs: map[int64]map[string]componentConfig{report.GetSpecRevision(): configuration},
		request: ReadRequest{
			Scope: Scope{
				Address: query.Address, AssignmentGeneration: report.GetAssignmentGeneration(),
				SpecRevision: report.GetSpecRevision(), ProtectedTargetsDigest: query.ProtectedTargetsDigest,
			},
			ProtectedTargets:         slices.Clone(query.ProtectedTargets),
			InitialWorkloadPlacement: query.InitialWorkloadPlacement,
			InitialJobComponent:      query.InitialJobComponent,
			Historical:               report.GetSpecRevision() < query.DesiredRevision,
		},
	}
	if err := validateDiagnostics(report.GetDiagnostics(), configuration); err != nil {
		return Result{}, err
	}
	components, err := e.prepareComponents(configuration)
	if err != nil {
		return Result{}, err
	}
	retirements, err := e.prepareRetirements()
	if err != nil {
		return Result{}, err
	}
	workloadRetirements, err := e.prepareWorkloadRetirements()
	if err != nil {
		return Result{}, err
	}
	if err := e.read(ctx, authority); err != nil {
		return Result{}, err
	}

	result := Result{
		Observation: &ioriv1.UserObservation{
			AssignmentGeneration: report.GetAssignmentGeneration(), SpecRevision: report.GetSpecRevision(),
			ObservedAt: proto.CloneOf(report.GetObservedAt()),
		},
		Complete: true,
	}
	current, _ := authority.(CurrentWorkloadVerifier)
	for _, item := range components {
		var status *ioriv1.ComponentStatus
		var ready, terminal bool
		if item.spec.spec.GetKind() == "job" {
			status, ready, terminal, err = e.evaluateJob(ctx, item, &result)
		} else if item.spec.spec.GetSuspended() {
			status, err = e.evaluateSuspension(ctx, item, authority)
			terminal = item.input.GetState() == "failed"
		} else {
			status, ready, terminal, err = e.evaluateWorkload(ctx, item, &result)
		}
		if err != nil {
			return Result{}, err
		}
		if current != nil && ready && item.spec.spec.GetKind() != "job" && !e.request.Historical {
			route := refOf(item.spec.spec.GetRoute())
			err := current.VerifyCurrentWorkload(ctx, CurrentWorkload{
				Scope: e.request.Scope, ProtectedTargets: e.request.ProtectedTargets, ControllerSubjectID: query.ControllerSubjectID,
				ComponentID: item.input.GetComponentId(), RouteID: route.id, RouteVersion: route.version, RouteTarget: e.rows[item.route].Target,
				DeclaredImage: item.spec.spec.GetImage(), Replicas: item.spec.spec.GetReplicas(),
				ObservedAt: e.observedAt, Point: e.rows[item.instances], InitialWorkloadPlacement: query.InitialWorkloadPlacement,
			})
			if errors.Is(err, ErrCurrentWorkloadMismatch) {
				return Result{}, invalid(item.field+"/readyInstances", "the live Kubernetes workload changed after observation")
			}
			if err != nil || ctx.Err() != nil {
				return Result{}, apierror.Dependency()
			}
			if cohort, ok := e.usageCohort(item); ok {
				result.UsageCohorts = append(result.UsageCohorts, cohort)
			}
		}
		result.Observation.Components = append(result.Observation.Components, status)
		if ready {
			result.Observation.ReadyComponents = append(result.Observation.ReadyComponents, status.GetComponentId())
		}
		if terminal && status.GetKind() != "job" && !hasFailureDiagnostic(report.GetDiagnostics(), status.GetComponentId()) {
			result.addDiagnostic(status.GetComponentId(), "CAUSE_UNKNOWN", "reconcile", "controller", "contact_platform_operator")
		}
		result.Complete = result.Complete && ready
		result.Terminal = result.Terminal || terminal
	}

	for _, item := range retirements {
		route, err := e.evaluateRetirement(ctx, item)
		if err != nil {
			return Result{}, err
		}
		result.Routes = append(result.Routes, route)
	}
	result.WorkloadRetirements, err = e.evaluateWorkloadRetirements(workloadRetirements)
	if err != nil {
		return Result{}, err
	}
	for _, diagnostic := range report.GetDiagnostics() {
		result.appendDiagnostic(proto.CloneOf(diagnostic))
	}
	slices.SortFunc(result.Routes, func(a, b store.StatusRouteEvidence) int {
		if order := strings.Compare(a.RouteID, b.RouteID); order != 0 {
			return order
		}
		return strings.Compare(a.RouteVersion, b.RouteVersion)
	})
	return result, nil
}

func (e *evaluator) addItem(item ReadItem, field string) string {
	item.ID = fmt.Sprintf("i%d", len(e.request.Items)+1)
	e.request.Items = append(e.request.Items, item)
	e.fields[item.ID] = field
	return item.ID
}

func (e *evaluator) read(ctx context.Context, authority Authority) error {
	if len(e.request.Items) == 0 {
		return nil
	}
	if authority == nil {
		return apierror.Dependency()
	}
	result, err := authority.ReadStatusEvidence(ctx, e.request)
	if err != nil || ctx.Err() != nil || result.Scope != e.request.Scope || len(result.Items) != len(e.request.Items) {
		return apierror.Dependency()
	}
	e.rows = make(map[string]ReadEvidence, len(result.Items))
	for _, row := range result.Items {
		if _, repeated := e.rows[row.ID]; repeated {
			return apierror.Dependency()
		}
		e.rows[row.ID] = row
	}
	for _, item := range e.request.Items {
		row, found := e.rows[item.ID]
		if !found || row.Kind != item.Kind || row.Target.Kind != targetKind(item.Kind) || !slices.Contains(e.query.ProtectedTargets, row.Target) {
			return apierror.Dependency()
		}
		switch row.Result {
		case MissingOrMismatch:
			return invalid(e.fields[item.ID], "claim does not match the effect owner's evidence")
		case Confirmed:
			if err := e.validateMeasurement(item, row); err != nil {
				return err
			}
		default:
			return apierror.Dependency()
		}
	}
	return nil
}

func targetKind(kind string) string {
	switch kind {
	case KindInstances, KindRetiredWorkload:
		return "workloads"
	case KindRoute, KindRetiredRoute:
		return "routes"
	case KindJob:
		return "jobs"
	default:
		return ""
	}
}

func (e *evaluator) validateMeasurement(item ReadItem, row ReadEvidence) error {
	field := e.fields[item.ID]
	if !opaqueID.MatchString(row.SnapshotID) || row.MeasuredAt.IsZero() || row.ReadAt.Before(row.MeasuredAt) ||
		row.ReadAt.After(e.query.Now.Add(MaxFutureSkew)) ||
		row.ValidFrom.IsZero() != row.ValidThrough.IsZero() ||
		(!row.ValidFrom.IsZero() && (row.ValidFrom.After(row.ValidThrough) || row.ValidThrough.After(row.MeasuredAt))) {
		return apierror.Dependency()
	}
	latest := row.MeasuredAt
	if row.Kind == KindJob {
		latest = row.ReadAt
	}
	if e.observedAt.After(latest) {
		return invalid(field, "report timestamp is later than the authoritative observation")
	}
	if item.SnapshotID != "" && row.SnapshotID != item.SnapshotID {
		return invalid(field, "snapshot ID does not match the effect owner's evidence")
	}
	return nil
}

func covers(row ReadEvidence, at time.Time) bool {
	return !row.ValidFrom.IsZero() && !at.Before(row.ValidFrom) && !at.After(row.ValidThrough)
}

func snapshotConfig(snapshot *ioriv1.SpecSnapshot, revision int64) (map[string]componentConfig, error) {
	if snapshot.GetRevision() != revision || snapshot.GetSpec() == nil {
		return nil, apierror.Dependency()
	}
	components := snapshot.GetSpec().GetComponents()
	if len(components) == 0 || len(components) > maxComponents {
		return nil, apierror.Dependency()
	}
	fingerprints := make(map[string]string, len(snapshot.GetComponentFingerprints()))
	for _, fp := range snapshot.GetComponentFingerprints() {
		if _, exists := fingerprints[fp.GetComponentId()]; exists || !digest.MatchString(fp.GetFingerprint()) {
			return nil, apierror.Dependency()
		}
		fingerprints[fp.GetComponentId()] = fp.GetFingerprint()
	}
	configs := make(map[string]componentConfig, len(components))
	for _, c := range components {
		image, err := spec.ParseImage(c.GetImage())
		if _, exists := configs[c.GetComponentId()]; exists || err != nil || fingerprints[c.GetComponentId()] == "" {
			return nil, apierror.Dependency()
		}
		configs[c.GetComponentId()] = componentConfig{c, image.Digest, fingerprints[c.GetComponentId()]}
	}
	return configs, nil
}

func (e *evaluator) loadConfig(ctx context.Context, revision int64, field string) (map[string]componentConfig, error) {
	if config, ok := e.configs[revision]; ok {
		return config, nil
	}
	if e.query.LoadSpec == nil {
		return nil, apierror.Dependency()
	}
	snapshot, err := e.query.LoadSpec(ctx, revision)
	if errors.Is(err, store.ErrNotFound) || (snapshot == nil && err == nil) {
		return nil, invalid(field, "evidence references an unknown declaration")
	}
	if err != nil {
		return nil, apierror.Dependency()
	}
	config, err := snapshotConfig(snapshot, revision)
	if err != nil {
		return nil, err
	}
	e.configs[revision] = config
	return config, nil
}

func (r *Result) addDiagnostic(component, code, stage, source, next string) {
	diagnostic := &ioriv1.Diagnostic{Code: code, Stage: stage, Source: source, NextAction: next}
	if component != "" {
		diagnostic.ComponentId = proto.String(component)
	}
	r.appendDiagnostic(diagnostic)
}

func (r *Result) appendDiagnostic(diagnostic *ioriv1.Diagnostic) {
	if len(r.Diagnostics) < maxDiagnostics && !slices.ContainsFunc(r.Diagnostics, func(current *ioriv1.Diagnostic) bool {
		return proto.Equal(current, diagnostic)
	}) {
		r.Diagnostics = append(r.Diagnostics, diagnostic)
	}
}

func hasFailureDiagnostic(diagnostics []*ioriv1.Diagnostic, component string) bool {
	return slices.ContainsFunc(diagnostics, func(diagnostic *ioriv1.Diagnostic) bool {
		return (diagnostic.ComponentId == nil || diagnostic.GetComponentId() == component) &&
			diagnostic.GetNextAction() != "wait_for_reconciliation"
	})
}

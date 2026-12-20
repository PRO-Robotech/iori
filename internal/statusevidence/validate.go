// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxComponents = 32
	maxInstances  = 50
	maxTargets    = 100

	// MaxFutureSkew is the allowance for timestamps from independent reporters and owners.
	MaxFutureSkew = 5 * time.Second
	// Preserve the bounded read-back batch even with the maximum route and
	// component claims. Further removals can be confirmed in later reports.
	MaxWorkloadRetirementObservations = 64
)

var (
	opaqueID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	digest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func invalid(field, message string) error {
	return apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", field, "INVALID_EVIDENCE", message)
}

// ValidateHeader checks the bounded envelope before evidence is read. The
// transactional caller checks the report timestamp against assignment history.
func ValidateHeader(report *ioriv1.StatusReport, now time.Time) error {
	switch {
	case report == nil:
		return invalid("/report", "provide a status report")
	case report.GetAssignmentGeneration() <= 0:
		return invalid("/report/assignmentGeneration", "use a positive assignment generation")
	case report.GetSpecRevision() <= 0:
		return invalid("/report/specRevision", "use a positive declaration revision")
	case report.GetSequence() <= 0:
		return invalid("/report/sequence", "use a positive report sequence")
	case !validStamp(report.GetObservedAt()) || report.GetObservedAt().AsTime().After(now.Add(MaxFutureSkew)):
		return invalid("/report/observedAt", "use a valid observation timestamp within the clock allowance")
	case len(report.GetComponents()) == 0 || len(report.GetComponents()) > maxComponents:
		return invalid("/report/components", "provide between one and 32 observed components")
	case len(report.GetDiagnostics()) > maxDiagnostics:
		return invalid("/report/diagnostics", "provide at most 32 diagnostic entries")
	case len(report.GetRouteRetirements()) > store.MaxRouteRetirements:
		return invalid("/report/routeRetirements", "provide at most 128 retired-route observations")
	case len(report.GetWorkloadRetirements()) > MaxWorkloadRetirementObservations:
		return invalid("/report/workloadRetirements", "provide at most 64 retired-workload observations")
	}
	return nil
}

func validStamp(stamp *timestamppb.Timestamp) bool {
	return stamp != nil && stamp.CheckValid() == nil && stamp.GetNanos()%int32(time.Millisecond) == 0
}

func (e *evaluator) prepareComponents(config map[string]componentConfig) ([]work, error) {
	if len(e.report.GetComponents()) != len(config) {
		return nil, invalid("/report/components", "observe each declared component exactly once")
	}
	seen := make(map[string]bool, len(config))
	components := make([]work, 0, len(config))
	for i, input := range e.report.GetComponents() {
		id := input.GetComponentId()
		field := fmt.Sprintf("/report/components/%d", i)
		component, found := config[id]
		if !found || seen[id] || input.GetKind() != component.spec.GetKind() {
			return nil, invalid(field, "component ID and kind must match the declaration exactly once")
		}
		seen[id] = true
		item := work{field: field, input: input, spec: component}
		var err error
		if component.spec.GetKind() == "job" {
			err = e.prepareJob(&item)
		} else {
			err = e.prepareWorkload(&item)
		}
		if err != nil {
			return nil, err
		}
		components = append(components, item)
	}
	slices.SortFunc(components, func(a, b work) int {
		return strings.Compare(a.input.GetComponentId(), b.input.GetComponentId())
	})
	return components, nil
}

func (e *evaluator) prepareWorkload(item *work) error {
	input := item.input
	if !oneOf(input.GetKind(), "web", "worker") || !oneOf(input.GetState(), "pending", "ready", "retrying", "failed", "suspended") ||
		input.RunKey != nil || input.RunDefinitionDigest != nil || input.CompletedAt != nil ||
		input.ImageDigest != nil || input.RuntimeImageDigest != nil || input.ExecutionEvidenceRef != nil || input.PreviousResult != nil {
		return invalid(item.field, "fields do not match the observed workload kind or state")
	}
	if item.spec.spec.GetSuspended() {
		if input.GetState() == "ready" || len(input.GetReadyInstances()) != 0 || input.GetRoute() != nil {
			return invalid(item.field, "a suspended workload cannot report serving instances or a route")
		}
		return nil
	}
	if input.GetState() == "suspended" {
		return invalid(item.field+"/state", "suspension must match the saved declaration")
	}
	instances := input.GetReadyInstances()
	if err := validateInstanceList(instances, maxInstances, item.field+"/readyInstances"); err != nil {
		return err
	}
	if len(instances) > 0 {
		ids := make([]string, 0, len(instances))
		for _, instance := range instances {
			ids = append(ids, instance.GetInstanceId())
		}
		slices.Sort(ids)
		item.instances = e.addItem(ReadItem{
			Kind: KindInstances, ComponentID: input.GetComponentId(), InstanceIDs: ids, ObservedAt: e.observedAt,
		}, item.field+"/readyInstances")
	}
	route := input.GetRoute()
	if route == nil {
		return nil
	}
	field := item.field + "/route"
	if input.GetKind() != "web" || item.spec.spec.GetRoute() == nil || refOf(route.GetRef()) != refOf(item.spec.spec.GetRoute()) {
		return invalid(field+"/ref", "route reference must match the component declaration")
	}
	if !validEndpoint(route.GetEndpoint()) || !opaqueID.MatchString(route.GetDestinationSnapshotId()) {
		return invalid(field, "provide a valid HTTPS endpoint and owner snapshot ID")
	}
	if (route.ProbeHttpStatus != nil && (route.GetProbeHttpStatus() < 100 || route.GetProbeHttpStatus() > 599)) ||
		(route.ProbeVerifiedRevision != nil && route.GetProbeVerifiedRevision() <= 0) {
		return invalid(field, "probe fields are outside their allowed range")
	}
	if err := validateInstanceList(route.GetActiveDestinations(), maxTargets, field+"/activeDestinations"); err != nil {
		return err
	}
	ref := refOf(route.GetRef())
	item.route = e.addItem(ReadItem{
		Kind: KindRoute, ComponentID: input.GetComponentId(), RouteID: ref.id, RouteVersion: ref.version,
		SnapshotID: route.GetDestinationSnapshotId(),
	}, field)
	return nil
}

func validateInstanceList(instances []*ioriv1.InstanceEvidence, maxCount int, field string) error {
	if len(instances) > maxCount {
		return invalid(field, "too many instance evidence entries")
	}
	seen := make(map[string]bool, len(instances))
	for i, instance := range instances {
		id := instance.GetInstanceId()
		if seen[id] || !opaqueID.MatchString(id) || instance.GetRevision() <= 0 ||
			!digest.MatchString(instance.GetImageDigest()) || !digest.MatchString(instance.GetRuntimeImageDigest()) ||
			!digest.MatchString(instance.GetAppliedFingerprint()) {
			return invalid(fmt.Sprintf("%s/%d", field, i), "invalid or duplicate instance evidence")
		}
		seen[id] = true
	}
	return nil
}

func (e *evaluator) prepareRetirements() ([]retirement, error) {
	open := make(map[routeRef]int64, len(e.query.Retirements))
	for _, item := range e.query.Retirements {
		open[routeRef{item.RouteID, item.RouteVersion}] = item.RemovedAtRevision
	}
	seen := make(map[routeRef]bool, len(e.report.GetRouteRetirements()))
	retirements := make([]retirement, 0, len(e.report.GetRouteRetirements()))
	for i, input := range e.report.GetRouteRetirements() {
		field := fmt.Sprintf("/report/routeRetirements/%d", i)
		ref := refOf(input.GetRef())
		if input == nil || !opaqueID.MatchString(ref.id) || !opaqueID.MatchString(ref.version) ||
			!opaqueID.MatchString(input.GetDestinationSnapshotId()) || seen[ref] ||
			input.GetRemovedAtRevision() <= 0 || input.GetRemovedAtRevision() > e.report.GetSpecRevision() ||
			routeComponent(e.configs[e.report.GetSpecRevision()], ref) != "" ||
			(e.query.DesiredRevision == e.report.GetSpecRevision() && open[ref] != input.GetRemovedAtRevision()) {
			return nil, invalid(field, "retirement must identify one exact route removal and owner snapshot")
		}
		seen[ref] = true
		count, unknown := input.GetActiveDestinationsForEnvironment(), input.GetUnattributedDestinationCount()
		revisions := input.GetServingRevisions()
		if input.ActiveDestinationsForEnvironment == nil || input.UnattributedDestinationCount == nil ||
			count < 0 || count > maxTargets || unknown < 0 || unknown > count ||
			len(revisions) > int(count-unknown) || (count > unknown && len(revisions) == 0) ||
			(input.InstalledFenceRevision != nil && input.GetInstalledFenceRevision() <= 0) {
			return nil, invalid(field, "retirement counts, serving revisions and fence must form a possible snapshot")
		}
		sorted := slices.Clone(revisions)
		slices.Sort(sorted)
		for i, revision := range sorted {
			if revision <= 0 || (i > 0 && sorted[i-1] == revision) {
				return nil, invalid(field+"/servingRevisions", "provide distinct positive serving revisions")
			}
		}
		item := e.addItem(ReadItem{
			Kind: KindRetiredRoute, RouteID: ref.id, RouteVersion: ref.version,
			SnapshotID: input.GetDestinationSnapshotId(), RemovedAtRevision: input.GetRemovedAtRevision(),
		}, field)
		retirements = append(retirements, retirement{field, input, item})
	}
	return retirements, nil
}

func validEndpoint(value string) bool {
	if len(value) > 512 || !strings.HasPrefix(value, "https://") || strings.Contains(value, "#") {
		return false
	}
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Opaque != "" {
		return false
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.Atoi(port)
		return err == nil && number > 0 && number <= 65535
	}
	return true
}

func oneOf(input string, options ...string) bool { return slices.Contains(options, input) }

func validateDiagnostics(diagnostics []*ioriv1.Diagnostic, config map[string]componentConfig) error {
	for i, diagnostic := range diagnostics {
		field := fmt.Sprintf("/report/diagnostics/%d", i)
		if !oneOf(diagnostic.GetCode(), "IMAGE_UNAVAILABLE", "BINDING_NOT_AVAILABLE", "BINDING_VERSION_MISMATCH",
			"SCHEDULING_BLOCKED", "PROBE_FAILED", "INSUFFICIENT_READY_INSTANCES", "MIXED_TRAFFIC", "ROUTE_UNVERIFIED",
			"APPLIED_CONFIG_MISMATCH", "UNVERIFIED_FENCE", "JOB_FAILED", "JOB_OUTCOME_UNKNOWN", "ROUTE_RETIREMENT_PENDING",
			"CONTROLLER_FAILURE", "CAUSE_UNKNOWN") ||
			!oneOf(diagnostic.GetStage(), "resolve_artifact", "resolve_binding", "apply", "verify_instances", "verify_route", "verify_job", "reconcile") ||
			!oneOf(diagnostic.GetSource(), "registry", "binding_provider", "controller", "kubernetes", "route_provider", "job_ledger") ||
			!oneOf(diagnostic.GetNextAction(), "fix_spec", "contact_platform_operator", "contact_registry_owner",
				"contact_binding_owner", "investigate_job_outcome", "wait_for_reconciliation") {
			return invalid(field, "use a supported diagnostic code, stage, source and next action")
		}
		component, hasComponent := config[diagnostic.GetComponentId()]
		if diagnostic.ComponentId != nil && !hasComponent {
			return invalid(field+"/componentId", "diagnostic component must occur in the declaration")
		}
		binding := diagnostic.GetBinding()
		if binding == nil {
			if oneOf(diagnostic.GetCode(), "BINDING_NOT_AVAILABLE", "BINDING_VERSION_MISMATCH") {
				return invalid(field+"/binding", "binding diagnostic must identify a declared binding")
			}
			continue
		}
		if !hasComponent || !matchesBinding(component.spec, binding.GetKind(), binding.GetSlot()) {
			return invalid(field+"/binding", "binding kind and slot must match the declaration")
		}
	}
	return nil
}

func matchesBinding(component *ioriv1.ComponentSpec, kind, slot string) bool {
	if kind == "route" {
		return slot == "route" && component.GetRoute() != nil
	}
	return slices.ContainsFunc(component.GetBindings(), func(binding *ioriv1.EnvBinding) bool {
		return binding.GetKind() == kind && binding.GetEnvName() == slot
	})
}

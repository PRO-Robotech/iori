// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package statusevidence validates controller reports against effect-owner read-back.
package statusevidence

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	KindInstances       = "instances"
	KindRoute           = "route"
	KindRetiredRoute    = "retired_route"
	KindRetiredWorkload = "retired_workload"
	KindJob             = "job"

	Confirmed         = "confirmed"
	MissingOrMismatch = "missing_or_mismatch"
	Unavailable       = "unavailable"
)

// Authority resolves owners by the configured installation, scope, selector and
// protected target inventory. Implementations authenticate read-only owners and
// return one result per selector. In particular, implementers confirm runtime
// identity and image provenance and obtain complete ingress snapshots before
// returning Confirmed. For a removed workload they match the physical slot
// coverage from the placement owner with that of the evidence owner. No
// report field supplies a connection address.
type Authority interface {
	ReadStatusEvidence(context.Context, ReadRequest) (ReadResult, error)
}

var ErrCurrentWorkloadMismatch = errors.New("the current workload differs from the verified observation")

// CurrentWorkloadVerifier can veto current readiness after the immutable
// report, route and instance evidence has passed validation.
type CurrentWorkloadVerifier interface {
	VerifyCurrentWorkload(context.Context, CurrentWorkload) error
}

// CurrentSuspensionVerifier independently verifies that the exact native
// Deployment and its Pod inventory have converged to zero for this revision.
type CurrentSuspensionVerifier interface {
	VerifyCurrentSuspension(context.Context, CurrentSuspension) error
}

type CurrentSuspension struct {
	Scope                            Scope
	ProtectedTargets                 []store.FenceTarget
	ControllerSubjectID, ComponentID string
	ObservedAt                       time.Time
	InitialWorkloadPlacement         bool
}

// SuspensionObservationWindow bounds the independent live check around the
// controller's report. Sustained delays require a new controller observation.
const SuspensionObservationWindow = 15 * time.Second

type CurrentWorkload struct {
	Scope                                                   Scope
	ProtectedTargets                                        []store.FenceTarget
	RouteTarget                                             store.FenceTarget
	ControllerSubjectID, ComponentID, RouteID, RouteVersion string
	DeclaredImage                                           string
	Replicas                                                int32
	ObservedAt                                              time.Time
	Point                                                   ReadEvidence
	InitialWorkloadPlacement                                bool
}

type Query struct {
	Address                  store.Address
	ControllerSubjectID      string
	Spec                     *ioriv1.SpecSnapshot
	DesiredRevision          int64
	Retirements              []store.RouteRetirement
	WorkloadRetirements      []store.WorkloadRetirement
	MoreWorkloadRetirements  bool
	ProtectedTargets         []store.FenceTarget
	ProtectedTargetsDigest   string
	InitialWorkloadPlacement bool
	InitialJobComponent      string
	Now                      time.Time
	LoadSpec                 func(context.Context, int64) (*ioriv1.SpecSnapshot, error)
}

type Result struct {
	Observation         *ioriv1.UserObservation
	Diagnostics         []*ioriv1.Diagnostic
	Routes              []store.StatusRouteEvidence
	WorkloadRetirements []store.StatusWorkloadRetirementEvidence
	UsageCohorts        []contract.Cohort
	Complete            bool
	Terminal            bool
}

type Scope struct {
	Address                            store.Address
	AssignmentGeneration, SpecRevision int64
	ProtectedTargetsDigest             string
}

type ReadRequest struct {
	Scope                    Scope
	ProtectedTargets         []store.FenceTarget
	Items                    []ReadItem
	InitialWorkloadPlacement bool
	InitialJobComponent      string
	// Historical is set by Iori for a superseded declaration. The recorded
	// traffic can still contradict the current route without proving readiness.
	Historical bool
}

// ReadItem is a point selector. For workloads ObservedAt and the requested
// instance set select stored observations. For routes the opaque snapshot ID
// selects an immutable owner snapshot. Job evidence selects a ledger record.
type ReadItem struct {
	ID, Kind, ComponentID       string
	ComponentKind               string
	RouteID, RouteVersion       string
	SnapshotID                  string
	RunKey, RunDefinitionDigest string
	ExecutionEvidenceRef        string
	RemovedAtRevision           int64
	InstanceIDs                 []string
	ObservedAt                  time.Time
}

type ReadResult struct {
	Scope Scope
	Items []ReadEvidence
}

type ReadEvidence struct {
	ID, Kind, Result, SnapshotID                string
	Target                                      store.FenceTarget
	MeasuredAt, ReadAt, ValidFrom, ValidThrough time.Time
	Instances                                   []Instance
	Route                                       *Route
	Job                                         *Job
	WorkloadRetirement                          *WorkloadRetirement
	// SlotEpoch is the slot epoch attested by the instances owner for this observation.
	SlotEpoch int64
}

type WorkloadRetirement struct {
	ComponentID, ComponentKind, CoverageDigest string
	RemovedAtRevision                          int64
	InstalledFence                             *Fence
	Slots                                      []WorkloadRetirementSlot
}

type WorkloadRetirementSlot struct {
	TargetID, ClusterID, NamespaceUID, DeploymentUID, Disposition string
}

type Backend struct {
	ClusterID, NamespaceUID, PodUID string
}

type Binding struct {
	Kind, ID, Version, Slot string
}

type Instance struct {
	InstanceID, ImageDigest, RuntimeImageDigest, AppliedFingerprint string
	ProfileID, LaunchPlanDigest                                     string
	// ProfileDigest is filled only after independent workload profile readback.
	ProfileDigest               string
	Generation, Revision        int64
	Ready, RuntimeImageVerified bool
	Backend                     Backend
	Bindings                    []Binding
	// WorkloadUID is the workload identity attested by the instances owner.
	WorkloadUID string
}

type Route struct {
	RouteID, RouteVersion, ComponentID, Endpoint, EdgeConfigVersion string
	RemovedAtRevision                                               int64
	InstalledFence                                                  *Fence
	Destinations                                                    []Destination
	Probe                                                           *Probe
}

type Fence struct {
	Generation, Revision int64
}

type Destination struct {
	ID        string
	Accepting bool
	InFlight  int64
	Backend   Backend
	Instance  *Instance
}

type Probe struct {
	ID, SnapshotID, EdgeConfigVersion string
	Backend                           Backend
	StartedAt, CompletedAt            time.Time
	TLSVerified                       bool
	HTTPStatus                        int32
}

type Job struct {
	ComponentID, RunKey, RunDefinitionDigest, ExecutionEvidenceRef string
	SourceGeneration, SourceRevision                               int64
	State, ImageDigest, RuntimeImageDigest                         string
	JobUID                                                         string
	CompletedAt                                                    time.Time
	RuntimeImageVerified                                           bool
	Bindings                                                       []Binding
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadfence coordinates journaled writes in an external workload owner.
package workloadfence

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	ErrInvalid     = errors.New("invalid workload effect request")
	ErrDenied      = errors.New("workload effect not authorized")
	ErrStale       = errors.New("workload effect compare-and-swap rejected")
	ErrConflict    = errors.New("workload effect command conflicts with the journal")
	ErrUnavailable = errors.New("workload effect evidence unavailable")
)

// Key selects one workload target within an owner's canonical Environment.
type Key struct {
	InstallationID string
	OwnerID        string
	Address        store.Address
	TargetID       string
}

type Pair struct {
	Generation    int64
	Revision      int64
	TargetsDigest string
}

// Object denotes an apps/v1 Deployment pinned by the installation. A UID
// replacement requires an explicit recovery and a new protection boundary.
type Object struct {
	ClusterID    string
	Namespace    string
	NamespaceUID string
	Name         string
	UID          string
}

type ObjectState struct {
	Object          Object
	ResourceVersion string
	Gate            string
	Command         string
	// ServiceAccountUID is set by the installation reader after a live check.
	ServiceAccountUID string `json:",omitempty"`
}

// WorkloadIdentity describes the Kubernetes object lifetimes in an
// installation fence observation.
type WorkloadIdentity struct {
	ClusterID         string `json:"clusterId"`
	NamespaceUID      string `json:"namespaceUid"`
	DeploymentUID     string `json:"deploymentUid"`
	ServiceAccountUID string `json:"serviceAccountUid"`
}

func (i WorkloadIdentity) Valid() bool {
	return jwsv1.ValidID(i.ClusterID) && jwsv1.ValidID(i.NamespaceUID) && jwsv1.ValidID(i.DeploymentUID) &&
		jwsv1.ValidID(i.ServiceAccountUID) && i.NamespaceUID != i.DeploymentUID &&
		i.NamespaceUID != i.ServiceAccountUID && i.DeploymentUID != i.ServiceAccountUID
}

type WorkloadChange struct {
	Replicas   int32
	Template   json.RawMessage
	Retire     bool `json:",omitempty"`
	Deactivate bool `json:",omitempty"`
}

// Patch is frozen before dispatch. A nil Workload changes only the gate;
// a workload update changes replicas and the command marker. Deactivation
// and protected retirement pin the existing template in BeforeTemplateDigest.
type Patch struct {
	Before               ObjectState
	Gate                 string
	Command              string
	Workload             *WorkloadChange
	BeforeTemplateDigest string `json:",omitempty"`
}

type Backend interface {
	Read(context.Context) (ObjectState, error)
	Apply(context.Context, Patch) error
}

// DeactivationState is a point read of the exact protected Deployment's
// command marker, desired replica count and complete Pod template.
type DeactivationState struct {
	ObjectState
	Replicas       int32
	TemplateDigest string
}

type DeactivationReader interface {
	ReadDeactivation(context.Context) (DeactivationState, error)
}

type FenceState string

const (
	Closing   FenceState = "closing"
	Installed FenceState = "installed"
	Opening   FenceState = "opening"
	Open      FenceState = "open"
)

type CommandState string

const (
	Reserved  CommandState = "reserved"
	Committed CommandState = "committed"
	Stopped   CommandState = "stopped"
)

type Command struct {
	ID                 string
	ControllerIdentity string
	ComponentID        string
	Pair               Pair
	ChangeDigest       string
	IntentDigest       string
	Patch              Patch
	State              CommandState
	Outcome            *ObjectState
	Rollout            *RouteReservation     `json:",omitempty"`
	TrustedImage       *TrustedImageDecision `json:",omitempty"`
}

type SealIntent struct {
	Patch Patch
}

// BaseAdmission is the active base policy accepted for one exact workload gate.
type BaseAdmission struct {
	Key                Key
	Pair               Pair
	ControllerIdentity string
	PolicyGeneration   int64
	ActivationDigest   string `json:",omitempty"`
}

func (a *BaseAdmission) matches(fence Fence) bool {
	return a != nil && a.PolicyGeneration >= 0 && a.Key == fence.Key && a.Pair == fence.Pair &&
		a.ControllerIdentity == fence.ControllerIdentity &&
		(a.ActivationDigest == "" || (digestPattern.MatchString(a.ActivationDigest) && a.ActivationDigest == fence.BarrierDigest))
}

func sameBaseAdmission(a, b *BaseAdmission) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

type Fence struct {
	Key                Key
	Pair               Pair
	Object             Object
	Epoch              int64
	Sequence           int64
	State              FenceState
	Gate               string
	PriorOpen          string
	LastCommand        string
	ControllerIdentity string
	InstalledAt        time.Time
	BarrierExpiresAt   time.Time
	BarrierDigest      string
	BaseAdmission      *BaseAdmission    `json:",omitempty"`
	TrustedAdmission   *TrustedAdmission `json:",omitempty"`
	Pending            *Command
	Seal               *SealIntent
	RouteScope         *routeledger.Scope `json:",omitempty"`
}

type Snapshot struct {
	Fence   *Fence
	Command *Command
	ReadAt  time.Time
}

// Journal confirms the write or observed boundary on the approved remote WAL
// before returning, including a replay, a missing read or a stale comparison.
type Journal interface {
	Read(ctx context.Context, key Key, commandID string) (Snapshot, error)
	LatestCommitted(ctx context.Context, key Key, sequence int64) (*Command, error)
	CompareAndSwap(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error)
}

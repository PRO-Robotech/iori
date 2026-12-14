// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jobledger coordinates external Job effects using durable permits and
// Kubernetes name arbitration. The Iori API only reads their reported outcome.
package jobledger

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	ErrInvalid     = errors.New("invalid job effect request")
	ErrDenied      = errors.New("job effect not authorized")
	ErrStale       = errors.New("job effect fence has changed")
	ErrConflict    = errors.New("job effect conflicts with the journal")
	ErrUnavailable = errors.New("job effect evidence unavailable")
	ErrSlotEmpty   = errors.New("authoritative job slot is empty")
)

type Scope struct {
	InstallationID, OwnerID, TargetID string
	Address                           store.Address
}

type Pair struct {
	Generation, Revision int64
	TargetsDigest        string
}

type Gate struct {
	Scope        Scope
	Pair         Pair
	ControllerID string
	Open         bool
}

type BarrierSubmission struct {
	ObservedAt time.Time
	Proofs     []fenceproof.Proof
}

// ClosedFence records the interval over which the exact gate and all its
// predecessor effects are known to have been closed.
type ClosedFence struct {
	Gate                Gate
	ReadyAt, MeasuredAt time.Time
	EvidenceRef         string
}

func (f ClosedFence) Covers(gate Gate, observedAt time.Time) bool {
	digest, ok := strings.CutPrefix(f.EvidenceRef, "fence-")
	return f.Gate == gate && gate.valid() && !gate.Open && ok && digestPattern.MatchString("sha256:"+digest) &&
		f.ReadyAt.Unix() > 0 && !observedAt.Before(f.ReadyAt) && !observedAt.After(f.MeasuredAt)
}

// OpeningPermit binds the opening transition to complete barrier evidence and
// its active policy epoch. Its deadline governs the transition into an open epoch.
type OpeningPermit struct {
	ExpiresAt     time.Time
	BarrierDigest string
	Admission     PolicyAdmission
}

func (p OpeningPermit) valid() bool {
	return p.ExpiresAt.Unix() > 0 && p.ExpiresAt.Nanosecond() == 0 && digestPattern.MatchString(p.BarrierDigest) &&
		(p.Admission.ActivationBundleDigest == "" || p.Admission.ActivationBundleDigest == p.BarrierDigest)
}

type Key struct {
	InstallationID string
	Address        store.Address
	ComponentID    string
	RunKey         string
}

type Slot struct {
	ClusterID, Namespace, NamespaceUID, Name string
}

type Ticket struct {
	Key                                                       Key
	Scope                                                     Scope
	Pair                                                      Pair
	ControllerID, DefinitionDigest, ChangeDigest, ImageDigest string
	Slot                                                      Slot
	RunMarker, FenceMarker                                    string
}

// PolicyAdmission binds the authoritative policy epoch to the exact gate.
// Trusted dispatches also bind the native manifest and registry proof expiry.
type PolicyAdmission struct {
	Gate                                   Gate
	PolicyGeneration                       int64
	PolicyID, PolicyRevision, PolicyDigest string
	ActivationBundleDigest                 string
	ManifestDigest                         string
	UsableUntil                            time.Time
}

func (a PolicyAdmission) matches(gate Gate) bool {
	if a.Gate != gate || !a.epoch().validEpoch() {
		return false
	}
	if !a.Trusted() || !gate.Open {
		return a.ManifestDigest == "" && a.UsableUntil.IsZero()
	}
	return digestPattern.MatchString(a.ManifestDigest) && a.UsableUntil.Unix() > 0 && a.UsableUntil.Nanosecond()%1000 == 0
}

// Trusted reports whether the epoch requires provenance.
func (a PolicyAdmission) Trusted() bool { return a.PolicyID != "" }

func (a PolicyAdmission) acceptsRuntimeImage(digest string) bool {
	return !a.Trusted() || a.ManifestDigest == digest
}

// Fresh checks the lifetime of established trusted evidence before dispatch.
func (a PolicyAdmission) Fresh(now time.Time) bool {
	return !a.Trusted() || now.Before(a.UsableUntil)
}

func (a PolicyAdmission) epoch() PolicyAdmission {
	a.ManifestDigest = ""
	a.UsableUntil = time.Time{}
	return a
}

func (a PolicyAdmission) validEpoch() bool {
	if !a.Gate.valid() || a.PolicyGeneration < 0 ||
		(a.ActivationBundleDigest != "" && !digestPattern.MatchString(a.ActivationBundleDigest)) {
		return false
	}
	if !a.Trusted() {
		return a.PolicyRevision == "" && a.PolicyDigest == ""
	}
	return a.PolicyGeneration > 0 && policyPattern.MatchString(a.PolicyID) && policyPattern.MatchString(a.PolicyRevision) &&
		digestPattern.MatchString(a.PolicyDigest)
}

const (
	PhysicalRun   = "run"
	PhysicalFence = "fence"
)

type Physical struct {
	UID  string
	Kind string
}

type State string

const (
	Reserved  State = "reserved"
	Created   State = "created"
	Fenced    State = "fenced"
	Succeeded State = "succeeded"
	Failed    State = "failed"
)

type Entry struct {
	Ticket        Ticket
	Admission     PolicyAdmission
	State         State
	Object        Physical
	FenceClaimed  bool
	FenceDispatch FenceDispatch
}

// FenceDispatch identifies the exact closed gate and Audit-ID used for a
// single fence CREATE. Historical boolean claims carry the zero value.
// Only the originating claim transaction can authorize dispatch.
type FenceDispatch struct {
	Gate    Gate
	AuditID string
}

func (d FenceDispatch) valid(ticket Ticket) bool {
	id, err := uuid.Parse(d.AuditID)
	return err == nil && id != uuid.Nil && id.String() == d.AuditID && d.Gate.valid() && !d.Gate.Open &&
		d.Gate.Scope == ticket.Scope && d.Gate.Pair.advances(ticket.Pair)
}

// HasAuditableFenceDispatch checks the exact closed successor and Audit-ID
// on a WAL-confirmed entry. Historical claims have no dispatch identity.
func (e Entry) HasAuditableFenceDispatch() bool {
	return e.FenceClaimed && e.FenceDispatch.valid(e.Ticket)
}

// HasBaseAdmission reports the policy admission written with this reservation.
func (e Entry) HasBaseAdmission() bool {
	return !e.Admission.Trusted() && e.Admission.matches(e.Ticket.openGate())
}

// HasTrustedAdmission reports the exact protected admission recorded for this reservation.
func (e Entry) HasTrustedAdmission() bool {
	return e.Admission.Trusted() && e.Admission.matches(e.Ticket.openGate())
}

// Journal grants each physical call only on the originating durable write.
// All reads, including absence, are confirmed by the installed WAL authority.
type Journal interface {
	Read(context.Context, Key) (*Entry, error)
	ReadGate(context.Context, Scope) (*Gate, error)
	ReadOpenActivation(context.Context, Gate) (string, error)
	ReadClosedFence(context.Context, Gate) (ClosedFence, error)
	Reserve(context.Context, Ticket, PolicyAdmission) (Entry, bool, error)
	Resolve(context.Context, Ticket, Physical) (Entry, error)
	Close(context.Context, Gate) (Gate, error)
	Open(context.Context, Gate, OpeningPermit) (Gate, error)
	Pending(context.Context, Scope) ([]Entry, error)
	ClaimFence(context.Context, Gate, Ticket) (bool, error)
}

// fenceDispatchJournal returns the identity only to the invocation whose
// claim was durably confirmed. An already spent claim returns the zero value.
type fenceDispatchJournal interface {
	ClaimFenceDispatch(context.Context, Gate, Ticket) (FenceDispatch, error)
}

// Backend addresses only its installed cluster and Namespace UID. Read may
// return ErrSlotEmpty only for authoritative absence in that same namespace.
type Backend interface {
	// ValidateRun checks immutable input locally before reserving a dispatch.
	ValidateRun(Ticket, json.RawMessage) error
	Read(context.Context, Ticket) (Physical, error)
	Create(context.Context, Ticket, json.RawMessage) error
}

type legacyFenceBackend interface {
	// PrepareFence validates the destination and prepares a single request.
	// Its send function is called only after the journal confirms a claim.
	PrepareFence(context.Context, Ticket) (func(context.Context) error, error)
}

type fenceDispatchBackend interface {
	PrepareFenceDispatch(context.Context, Ticket) (func(context.Context, string) error, error)
}

type Action string

const (
	CloseGate    Action = "close"
	SealRun      Action = "seal_run"
	ReadOpenGate Action = "read_open"
)

type Plan struct {
	Slot        Slot
	ImageDigest string
	PodTemplate json.RawMessage
}

// Authority authenticates the exact controller and signed target inventory.
// ReadFenceTransition verifies a closed fence attempt and returns the exact
// policy transition or nil for ordinary assignment fencing.
// AuthorizeOpen verifies the complete signed barrier for the exact current pair.
// SealRun additionally requires authority to close the predecessor's slots.
// Plan returns the approved render and policy admission for a new dispatch.
// AuthorizeRun also serves readback and historical outcome authorization.
type Authority interface {
	AuthorizeGate(context.Context, Action, Gate) error
	ReadOpenActivation(context.Context, Gate) (string, error)
	ReadFenceTransition(context.Context, Gate) (*fenceproof.TransitionIntent, error)
	AuthorizeOpen(context.Context, Gate, BarrierSubmission) (OpeningPermit, error)
	AuthorizeRun(context.Context, Gate, Key, string) error
	Plan(context.Context, Gate, Key, string) (Plan, PolicyAdmission, error)
	AuthorizeDispatch(context.Context, PolicyAdmission, Key, string) error
}

var (
	referencePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	policyPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	namePattern        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	runMarkerPattern   = regexp.MustCompile(`^run-[0-9a-f]{64}$`)
	fenceMarkerPattern = regexp.MustCompile(`^fence-[0-9a-f]{64}$`)
)

func validAddress(a store.Address) bool {
	return namePattern.MatchString(a.AccountID) && referencePattern.MatchString(a.ProjectID) &&
		referencePattern.MatchString(a.ApplicationID) && referencePattern.MatchString(a.EnvironmentID)
}

func (s Scope) valid() bool {
	return referencePattern.MatchString(s.InstallationID) && referencePattern.MatchString(s.OwnerID) &&
		referencePattern.MatchString(s.TargetID) && validAddress(s.Address)
}

func (p Pair) valid() bool {
	return p.Generation > 0 && p.Revision >= 0 && digestPattern.MatchString(p.TargetsDigest)
}

func (p Pair) advances(old Pair) bool {
	return p.Generation >= old.Generation && p.Revision >= old.Revision &&
		(p.Generation > old.Generation || (p.Revision > old.Revision && p.TargetsDigest == old.TargetsDigest))
}

func (g Gate) valid() bool {
	return g.Scope.valid() && g.Pair.valid() && referencePattern.MatchString(g.ControllerID)
}

func (k Key) valid() bool {
	return referencePattern.MatchString(k.InstallationID) && validAddress(k.Address) &&
		namePattern.MatchString(k.ComponentID) && referencePattern.MatchString(k.RunKey)
}

func (k Key) inside(s Scope) bool {
	return k.InstallationID == s.InstallationID && k.Address == s.Address
}

func (s Slot) valid() bool {
	return referencePattern.MatchString(s.ClusterID) && namePattern.MatchString(s.Namespace) &&
		referencePattern.MatchString(s.NamespaceUID) && namePattern.MatchString(s.Name)
}

func (t Ticket) valid() bool {
	return t.Key.valid() && t.Scope.valid() && t.Key.inside(t.Scope) && t.Pair.valid() && t.Pair.Revision > 0 &&
		referencePattern.MatchString(t.ControllerID) && t.Slot.valid() && t.Slot.Namespace == t.Key.Address.AccountID &&
		digestPattern.MatchString(t.DefinitionDigest) && digestPattern.MatchString(t.ChangeDigest) && digestPattern.MatchString(t.ImageDigest) &&
		runMarkerPattern.MatchString(t.RunMarker) && fenceMarkerPattern.MatchString(t.FenceMarker)
}

func (t Ticket) openGate() Gate {
	return Gate{Scope: t.Scope, Pair: t.Pair, ControllerID: t.ControllerID, Open: true}
}

func (p Physical) valid() bool {
	return referencePattern.MatchString(p.UID) && (p.Kind == PhysicalRun || p.Kind == PhysicalFence)
}

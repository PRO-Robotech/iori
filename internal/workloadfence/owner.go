// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	bootstrapGate = "bootstrap"
	emptyCommand  = "none"
)

var (
	identityPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type GateAction string

const (
	PrepareGate GateAction = "prepare"
	OpenGate    GateAction = "open"
)

// Authority verifies the assignment and plan for the authenticated controller.
// AuthorizeGate covers gate control and existing observations. A new opening
// or workload dispatch also requires AuthorizeBaseAdmission.
type Authority interface {
	AuthorizeGate(ctx context.Context, action GateAction, key Key, pair Pair, controller string) error
	AuthorizeBaseAdmission(ctx context.Context, key Key, pair Pair, controller string) (BaseAdmission, error)
	LoadChange(ctx context.Context, key Key, request WorkRequest) (WorkloadChange, error)
}

// Owner coordinates one pre-provisioned slot. Every replica shares the same
// journal and backend pin. Its caller authenticates the controller identity.
type Owner struct {
	key       Key
	object    Object
	journal   Journal
	backend   Backend
	authority Authority
	proofs    BarrierTrust
	routed    *RoutedSlotConfig
}

type BarrierTrust struct {
	Verifier         *fenceproof.Verifier
	Signer           *fenceproof.Signer
	TransitionSigner *fenceproof.TransitionSigner
}

func NewOwner(key Key, object Object, journal Journal, backend Backend, authority Authority, proofs BarrierTrust) (*Owner, error) {
	if !validKey(key) || object.Namespace != key.Address.AccountID || !validObject(object) ||
		journal == nil || backend == nil || authority == nil || proofs.Verifier == nil || proofs.Signer == nil {
		return nil, ErrInvalid
	}
	if proofs.TransitionSigner != nil {
		if _, ok := authority.(TransitionAuthority); !ok {
			return nil, ErrInvalid
		}
	}
	return &Owner{key: key, object: object, journal: journal, backend: backend, authority: authority, proofs: proofs}, nil
}

func (o *Owner) Key() Key { return o.key }

// ReadSlotIdentity confirms the installed object's current native identity for
// the authorized pair without changing the journal or Kubernetes.
func (o *Owner) ReadSlotIdentity(ctx context.Context, pair Pair, controller string) (Object, error) {
	if !pair.valid() || pair.Revision == 0 || !identityPattern.MatchString(controller) {
		return Object{}, ErrInvalid
	}
	if err := o.authority.AuthorizeGate(ctx, PrepareGate, o.key, pair, controller); err != nil {
		return Object{}, err
	}
	live, err := o.observeObject(ctx)
	if err != nil {
		return Object{}, err
	}
	if err := o.authority.AuthorizeGate(ctx, PrepareGate, o.key, pair, controller); err != nil {
		return Object{}, err
	}
	if ctx.Err() != nil {
		return Object{}, ctx.Err()
	}
	return live.Object, nil
}

type Observation struct {
	State            FenceState
	InventoryDigest  string
	SnapshotID       string
	MeasuredAt       time.Time
	ReadAt           time.Time
	InstalledAt      time.Time
	WorkloadIdentity WorkloadIdentity
	evidenceRef      string
	checkpoint       [sha256.Size]byte
}

type Progress struct {
	Pair     Pair
	State    FenceState
	Sequence int64
}

// Current retrieves the transition cursor without exposing command payloads.
func (o *Owner) Current(ctx context.Context) (Progress, error) {
	current, err := o.read(ctx, "")
	if err != nil || current.Fence == nil {
		return Progress{}, err
	}
	return Progress{Pair: current.Fence.Pair, State: current.Fence.State, Sequence: current.Fence.Sequence}, nil
}

// Observe returns a physically verified fence with zero unresolved commands.
// Both durable snapshots must agree around the authoritative Kubernetes GET.
func (o *Owner) Observe(ctx context.Context, pair Pair) (Observation, error) {
	return o.observe(ctx, pair, func(fence Fence) error {
		if err := o.authorizeObservation(ctx, fence); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// ScopedObservationAuthority checks the current admission of the exact
// installed controller for this fence. The installation binds its credentials
// to this dependency. The physical reader calls it after the Kubernetes read.
type ScopedObservationAuthority interface {
	AuthorizeScopedObservation(ctx context.Context, key Key, pair Pair, controller string, state FenceState) error
}

// ScopedObservationReader exposes only open-fence observations for a scoped
// workload readback. The gate-control and installed attestation paths use Owner.
type ScopedObservationReader struct {
	owner      *Owner
	controller string
	authority  ScopedObservationAuthority
}

func NewScopedObservationReader(owner *Owner, controller string, authority ScopedObservationAuthority) (*ScopedObservationReader, error) {
	if owner == nil || !validKey(owner.key) || !identityPattern.MatchString(controller) || authority == nil {
		return nil, ErrInvalid
	}
	return &ScopedObservationReader{owner: owner, controller: controller, authority: authority}, nil
}

// Observe checks the live authority against the physical open fence before
// accepting the matching closing WAL sequence.
func (r *ScopedObservationReader) Observe(ctx context.Context, key Key, pair Pair) (Observation, error) {
	if r == nil || r.owner == nil || ctx == nil || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	if key != r.owner.key {
		return Observation{}, ErrDenied
	}
	observation, err := r.owner.observe(ctx, pair, func(fence Fence) error {
		if fence.State != Open || fence.ControllerIdentity != r.controller || ctx.Err() != nil {
			return ErrUnavailable
		}
		if mark, _ := ctx.Value(observationStageObserverKey{}).(func(ObservationStage)); mark != nil {
			mark(ObservationLateAuthority)
		}
		if err := r.authority.AuthorizeScopedObservation(ctx, fence.Key, fence.Pair, r.controller, fence.State); err != nil || ctx.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	return observation, err
}

func (o *Owner) observe(ctx context.Context, pair Pair, authorize func(Fence) error) (Observation, error) {
	return observeFence(ctx, pair, o.read, o.observeObject, authorize)
}

type fenceSnapshotReader interface {
	Read(context.Context, Key, string) (Snapshot, error)
}

// OpenFenceReader checks native workload state using the same WAL/Kubernetes
// bracket as the writer. It holds no write capability.
type OpenFenceReader struct {
	key           Key
	cluster       string
	controller    string
	systemAccount string
	journal       fenceSnapshotReader
	physical      func(context.Context, Key, Object) (ObjectState, error)
}

// NewInstallationOpenFenceReader takes the tenant object's UID from the
// existing WAL-confirmed journal. Only the installation and cluster are
// configured at startup. The native Deployment name is its Environment ID.
func NewInstallationOpenFenceReader(installation, target, controller, cluster, systemAccount string,
	journal fenceSnapshotReader, physical func(context.Context, Key, Object) (ObjectState, error),
) (*OpenFenceReader, error) {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidID(target) || !jwsv1.ValidID(controller) ||
		!jwsv1.ValidID(cluster) || !ids.IsValid(systemAccount, "acc") || journal == nil || physical == nil {
		return nil, ErrInvalid
	}
	return &OpenFenceReader{
		key: Key{InstallationID: installation, OwnerID: target, TargetID: target}, cluster: cluster,
		controller: controller, systemAccount: systemAccount, journal: journal, physical: physical,
	}, nil
}

func (r *OpenFenceReader) Key() Key { return r.key }

func (r *OpenFenceReader) AllowsAddress(address store.Address) bool {
	return AllowsInstallationAddress(r.systemAccount, address)
}

// AllowsInstallationAddress applies the same tenant boundary to the journal
// reader and to the controller that observes physical workload objects.
func AllowsInstallationAddress(systemAccount string, address store.Address) bool {
	return ids.IsValid(systemAccount, "acc") && ids.IsValid(address.AccountID, "acc") && address.AccountID != systemAccount &&
		jwsv1.ValidID(address.ProjectID) && jwsv1.ValidApplicationID(address.ApplicationID) &&
		jwsv1.ValidEnvironmentID(address.EnvironmentID)
}

// Observe validates facts only. The ACL reconciler independently verifies the
// live assignment and Kaname decision before it can apply any permissions.
func (r *OpenFenceReader) Observe(ctx context.Context, address store.Address, pair Pair) (Observation, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	if !r.AllowsAddress(address) {
		return Observation{}, ErrDenied
	}
	key := r.key
	key.Address = address
	var object Object
	var identity WorkloadIdentity
	read := func(ctx context.Context, command string) (Snapshot, error) {
		result, err := r.journal.Read(ctx, key, command)
		if err != nil {
			return Snapshot{}, err
		}
		if object.UID == "" && result.Fence != nil {
			live := result.Fence.Object
			if !validObject(live) || live.ClusterID != r.cluster || live.Namespace != address.AccountID ||
				live.Name != address.EnvironmentID || result.Fence.ControllerIdentity != r.controller {
				return Snapshot{}, ErrDenied
			}
			object = live
		}
		return validateReadSnapshot(result, key, object, nil, command)
	}
	physical := func(ctx context.Context) (ObjectState, error) {
		result, err := r.physical(ctx, key, object)
		var valid bool
		identity, valid = result.InstallationIdentity(object)
		if err != nil || !valid {
			return ObjectState{}, ErrUnavailable
		}
		return result, nil
	}
	observation, err := observeFence(ctx, pair, read, physical, func(fence Fence) error {
		if fence.State != Open || fence.ControllerIdentity != r.controller || ctx.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Observation{}, err
	}
	observation.WorkloadIdentity = identity
	return observation, nil
}

func observeFence(ctx context.Context, pair Pair, read func(context.Context, string) (Snapshot, error),
	observeObject func(context.Context) (ObjectState, error), authorize func(Fence) error,
) (Observation, error) {
	if !pair.valid() {
		return Observation{}, ErrInvalid
	}
	mark, _ := ctx.Value(observationStageObserverKey{}).(func(ObservationStage))
	if mark != nil {
		mark(ObservationOpeningWAL)
	}
	first, err := read(ctx, "")
	if err != nil {
		return Observation{}, err
	}
	fence := first.Fence
	if fence == nil || fence.Pair != pair || (fence.State != Open && fence.State != Installed) || fence.Seal != nil ||
		fence.InstalledAt.IsZero() || first.ReadAt.Before(fence.InstalledAt) || (fence.State == Open && !fence.hasBarrier()) {
		return Observation{}, ErrUnavailable
	}
	if fence.Pending != nil {
		if report, _ := ctx.Value(observationFailureObserverKey{}).(func(ObservationFailure)); report != nil && fence.State == Open {
			report(ObservationFailurePending)
		}
		return Observation{}, ErrUnavailable
	}
	if mark != nil {
		mark(ObservationKubernetes)
	}
	physical, err := observeObject(ctx)
	if err != nil || physical.Gate != fence.Gate || physical.Command != fence.LastCommand {
		return Observation{}, ErrUnavailable
	}
	if err := authorize(*fence); err != nil {
		return Observation{}, err
	}
	if mark != nil {
		mark(ObservationClosingWAL)
	}
	last, err := read(ctx, "")
	if err != nil || ctx.Err() != nil || last.Fence == nil || last.Fence.Sequence != fence.Sequence || last.ReadAt.Before(first.ReadAt) {
		return Observation{}, ErrUnavailable
	}
	digest := "sha256:" + hashIdentity(fence)
	snapshot := identityDigest(struct {
		Digest      string
		MeasuredAt  time.Time
		ObjectState ObjectState
	}{digest, first.ReadAt, physical})
	return Observation{State: fence.State, InventoryDigest: digest, SnapshotID: "fence-" + hex.EncodeToString(snapshot[:]),
		MeasuredAt: first.ReadAt, ReadAt: last.ReadAt, InstalledAt: fence.InstalledAt,
		evidenceRef: installedEvidenceRef(*fence), checkpoint: snapshot}, nil
}

func (o *Owner) authorizeObservation(ctx context.Context, fence Fence) error {
	action := PrepareGate
	if fence.State == Open {
		action = OpenGate
	}
	return o.authority.AuthorizeGate(ctx, action, o.key, fence.Pair, fence.ControllerIdentity)
}

func (f Fence) hasBarrier() bool {
	return !f.InstalledAt.IsZero() && !f.BarrierExpiresAt.IsZero() && digestPattern.MatchString(f.BarrierDigest)
}

func (o *Owner) verifyBaseAdmission(ctx context.Context, fence Fence) error {
	if !fence.BaseAdmission.matches(fence) {
		return ErrUnavailable
	}
	admission, err := o.authority.AuthorizeBaseAdmission(ctx, o.key, fence.Pair, fence.ControllerIdentity)
	if err != nil {
		return err
	}
	if admission != *fence.BaseAdmission {
		return ErrStale
	}
	return nil
}

func (o *Owner) read(ctx context.Context, id string) (Snapshot, error) {
	result, err := o.journal.Read(ctx, o.key, id)
	if err != nil {
		return Snapshot{}, err
	}
	return validateReadSnapshot(result, o.key, o.object, o.routeScope(), id)
}

func validateReadSnapshot(result Snapshot, key Key, object Object, route *routeledger.Scope, id string) (Snapshot, error) {
	if result.ReadAt.IsZero() ||
		(result.Fence != nil && (result.Fence.Key != key || result.Fence.Object != object || result.Fence.Sequence <= 0)) ||
		(result.Command != nil && (result.Command.ID != id || id == "" || result.Fence == nil)) {
		return Snapshot{}, ErrUnavailable
	}
	if result.Fence != nil && !sameRouteScope(result.Fence.RouteScope, route) {
		return Snapshot{}, ErrDenied
	}
	return result, nil
}

func (o *Owner) commit(ctx context.Context, expected int64, next Fence, command *Command) (Snapshot, error) {
	if expected == math.MaxInt64 {
		return Snapshot{}, ErrUnavailable
	}
	next.Sequence = expected + 1
	result, err := o.journal.CompareAndSwap(ctx, expected, next, command)
	if err != nil {
		return Snapshot{}, err
	}
	if result.ReadAt.IsZero() || result.Fence == nil || result.Fence.Key != o.key || result.Fence.Object != o.object ||
		result.Fence.Sequence != next.Sequence || !sameRouteScope(result.Fence.RouteScope, o.routeScope()) ||
		!sameAdmission(next, *result.Fence) ||
		(command != nil && !sameJournalCommand(command, result.Command)) {
		return Snapshot{}, ErrUnavailable
	}
	return result, nil
}

func (o *Owner) routeScope() *routeledger.Scope {
	if o.routed == nil {
		return nil
	}
	return &o.routed.Scope
}

func (o *Owner) observeObject(ctx context.Context) (ObjectState, error) {
	result, err := o.backend.Read(ctx)
	if err != nil || !o.validObjectState(result) {
		return ObjectState{}, ErrUnavailable
	}
	return result, nil
}

func (o *Owner) validObjectState(state ObjectState) bool {
	return validObjectState(state, o.object)
}

// InstallationIdentity checks the same object and lifetime constraints at
// the infrastructure publication boundary and at the surrounding WAL reads.
func (s ObjectState) InstallationIdentity(object Object) (WorkloadIdentity, bool) {
	identity := WorkloadIdentity{ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID,
		DeploymentUID: object.UID, ServiceAccountUID: s.ServiceAccountUID}
	if !validObjectState(s, object) || !identity.Valid() {
		return WorkloadIdentity{}, false
	}
	return identity, true
}

func validObjectState(state ObjectState, object Object) bool {
	return state.Object == object && state.ResourceVersion != "" && len(state.ResourceVersion) <= 128 &&
		identityPattern.MatchString(state.Gate) && identityPattern.MatchString(state.Command)
}

func (p Pair) valid() bool {
	return p.Generation > 0 && p.Revision >= 0 && digestPattern.MatchString(p.TargetsDigest)
}

func (p Pair) succeeds(previous Pair) bool {
	return p.Generation >= previous.Generation && p.Revision >= previous.Revision &&
		(p.Generation != previous.Generation || p.TargetsDigest == previous.TargetsDigest)
}

func validKey(key Key) bool {
	return identityPattern.MatchString(key.InstallationID) && identityPattern.MatchString(key.OwnerID) &&
		identityPattern.MatchString(key.TargetID) && identityPattern.MatchString(key.Address.AccountID) &&
		identityPattern.MatchString(key.Address.ProjectID) && identityPattern.MatchString(key.Address.ApplicationID) &&
		identityPattern.MatchString(key.Address.EnvironmentID)
}

func validObject(obj Object) bool {
	return identityPattern.MatchString(obj.ClusterID) && identityPattern.MatchString(obj.Namespace) &&
		identityPattern.MatchString(obj.NamespaceUID) && identityPattern.MatchString(obj.Name) && identityPattern.MatchString(obj.UID)
}

// Internal identities contain only typed fields. In particular the int64
// coordinates and sequence retain their full precision in this encoding.
func hashIdentity(value any) string {
	digest := identityDigest(value)
	return hex.EncodeToString(digest[:])
}

func identityDigest(value any) [sha256.Size]byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic("invalid workload fence identity")
	}
	return sha256.Sum256(raw)
}

func hashBytes(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

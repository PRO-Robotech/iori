// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// NativePublicationObservation joins the immutable publication with the
// current workload assignment, federated identity, WAL approval and OpenBao
// endpoint identity.
type NativePublicationObservation struct {
	Publication              dborderowner.Publication `json:"publication"`
	DecisionID               string                   `json:"decisionId"`
	AssignmentID             string                   `json:"assignmentId"`
	AssignmentGeneration     int64                    `json:"assignmentGeneration"`
	AssignmentRevision       int64                    `json:"assignmentRevision"`
	WorkloadServiceAccountID string                   `json:"workloadServiceAccountId"`
	WorkloadClientID         string                   `json:"workloadClientId"`
	WALGeneration            uint64                   `json:"walGeneration"`
	ObservedAt               time.Time                `json:"observedAt"`
	ValidUntil               time.Time                `json:"validUntil"`
	ServerSPKISHA256         [sha256.Size]byte        `json:"serverSpkiSha256"`
}

// NativePublicationAuthority reads through one installed native writer. Each
// Read rechecks the target, the registry and the provider without cached facts.
type NativePublicationAuthority struct {
	profile          NativeDatabaseProviderProfileSession
	installation     *installationWorkloadPin
	subject          string
	serverSPKI       [sha256.Size]byte
	readOrder        nativeProviderOrderReader
	readInitialOrder nativeProviderOrderReader
	expectedBinding  func(dborderowner.Key) (dborderowner.Binding, error)
}

// PublicationAuthority binds the existing native writer and provider profile to
// one Environment. The configuration and Vault audience are the same trusted
// installation inputs used to open the writer.
func (o *NativeOwner) PublicationAuthority(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig, vaultAudience string,
) (*NativePublicationAuthority, error) {
	profile, err := o.ProviderProfileSession(config, probe, vaultAudience)
	if err != nil {
		return nil, err
	}
	spki := config.OpenBao.Broker.ServerSPKISHA256
	target := o.Coordinator.target
	if target.installation == nil || spki == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	return &NativePublicationAuthority{
		profile: profile, installation: target.installation, subject: "service_account:" + target.controllerID,
		serverSPKI: spki, readOrder: o.registry.FindProviderPublication,
		readInitialOrder: o.registry.FindInitialBindingOrder, expectedBinding: o.registry.ExpectedBinding,
	}, nil
}

// ProviderProfile returns the read-only provider profile of the same writer.
func (a *NativePublicationAuthority) ProviderProfile() NativeDatabaseProviderProfileSession {
	return a.profile
}

// Read returns the exact publication while its active spec and physical
// provider still match. The caller must authorize access to the key before
// using this authority and perform a fresh read at each protected boundary.
func (a *NativePublicationAuthority) Read(ctx context.Context, key dborderowner.Key) (NativePublicationObservation, error) {
	if a == nil {
		return NativePublicationObservation{}, dborderowner.ErrUnavailable
	}
	fact, err := a.readConfirmedOrder(ctx, key, a.readOrder, false)
	if err != nil {
		return NativePublicationObservation{}, err
	}
	current := fact.assignment
	return NativePublicationObservation{
		Publication: *fact.order.Publication, DecisionID: fact.order.Accepted.DecisionID, AssignmentID: current.id,
		AssignmentGeneration: current.source.AssignmentGeneration, AssignmentRevision: current.source.SpecRevision,
		WorkloadServiceAccountID: current.serviceAccountID, WorkloadClientID: current.clientID,
		WALGeneration: fact.walGeneration, ObservedAt: fact.observedAt, ValidUntil: fact.validUntil,
		ServerSPKISHA256: a.serverSPKI,
	}, nil
}

// NativeInitialBindingObservation describes an accepted, provisioned order.
// It has no publication or user credential and cannot authorize a read lease.
type NativeInitialBindingObservation struct {
	Accepted                                   dborderowner.AcceptedOrder
	Binding                                    dborderowner.Binding
	Vault                                      vaultkv.Endpoint
	Enrollment                                 databaseidentity.OpenBaoEnrollment
	AssignmentID                               string
	AssignmentGeneration, AssignmentRevision   int64
	WorkloadServiceAccountID, WorkloadClientID string
	WALGeneration                              uint64
	ObservedAt, ValidUntil                     time.Time
	ServerSPKISHA256                           [sha256.Size]byte
}

// ReadInitialBinding requires the same two live assignment and WAL observations
// as Read. The physical route comes exclusively from the installed registry.
func (a *NativePublicationAuthority) ReadInitialBinding(ctx context.Context, key dborderowner.Key) (NativeInitialBindingObservation, error) {
	var none NativeInitialBindingObservation
	if a == nil || a.expectedBinding == nil {
		return none, dborderowner.ErrUnavailable
	}
	fact, err := a.readConfirmedOrder(ctx, key, a.readInitialOrder, true)
	if err != nil {
		return none, err
	}
	binding, err := a.expectedBinding(key)
	addr := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, addr.AccountID, addr.ProjectID, addr.ApplicationID, addr.EnvironmentID, key.RequestID)
	if err != nil || !binding.Reference.Valid() || binding.LogicalVersion != "initial" || binding.Reference.Version != "1" ||
		binding.SourceID != source || !strings.HasPrefix(binding.Reference.Path, a.profile.Vault.KVMount+"/data/") ||
		!strings.HasSuffix(binding.Reference.Path, "/"+source) {
		return none, dborderowner.ErrDenied
	}
	if ctx.Err() != nil || !time.Now().Before(fact.validUntil) {
		return none, dborderowner.ErrUnavailable
	}
	current := fact.assignment
	return NativeInitialBindingObservation{
		Accepted: fact.order.Accepted, Binding: binding, Vault: a.profile.Vault, Enrollment: fact.enrollment,
		AssignmentID: current.id, AssignmentGeneration: current.source.AssignmentGeneration,
		AssignmentRevision: current.source.SpecRevision, WorkloadServiceAccountID: current.serviceAccountID,
		WorkloadClientID: current.clientID, WALGeneration: fact.walGeneration,
		ObservedAt: fact.observedAt, ValidUntil: fact.validUntil, ServerSPKISHA256: a.serverSPKI,
	}, nil
}

type nativeProviderOrderReader func(context.Context, dborderowner.Key) (dborderowner.Order, store.WALApproval, error)

type nativeConfirmedOrder struct {
	order                  dborderowner.Order
	assignment             nativePublicationAssignment
	enrollment             databaseidentity.OpenBaoEnrollment
	walGeneration          uint64
	observedAt, validUntil time.Time
}

func (a *NativePublicationAuthority) readConfirmedOrder(ctx context.Context, key dborderowner.Key,
	read nativeProviderOrderReader, initial bool,
) (nativeConfirmedOrder, error) {
	var none nativeConfirmedOrder
	if ctx == nil || ctx.Err() != nil || read == nil || a.profile.ReadProvider == nil || a.profile.ReadTarget == nil {
		return none, dborderowner.ErrUnavailable
	}
	if key.Scope != a.profile.Scope {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	assignment, identityUntil, err := a.readAssignment(ctx, key)
	if err != nil {
		return none, err
	}
	ctx, cancelIdentity := context.WithDeadline(ctx, identityUntil)
	defer cancelIdentity()

	order, approval, err := read(ctx, key)
	if err != nil {
		return none, err
	}
	if approval.Generation == 0 || !a.matchesOrder(assignment.source, order, initial) {
		return none, dborderowner.ErrDenied
	}
	resources := *order.Resources
	var publication dborderowner.Publication
	if !initial {
		publication = *order.Publication
	}
	provider, err := a.profile.ReadProvider(ctx)
	if err != nil {
		return none, err
	}
	if !provider.Enrollment.Valid() || !initial && provider.Enrollment != publication.Enrollment {
		return none, dborderowner.ErrDenied
	}
	ctx, cancelProvider := context.WithDeadline(ctx, provider.ValidUntil)
	defer cancelProvider()
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}

	confirmed, confirmedApproval, err := read(ctx, key)
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if err != nil {
		return none, err
	}
	if confirmedApproval != approval {
		return none, dborderowner.ErrUnavailable
	}
	// Close on the active workload. A spec or federation change while
	// waiting for the second WAL confirmation must invalidate the read.
	current, currentUntil, err := a.readAssignment(ctx, key)
	if err != nil {
		return none, err
	}
	if current != assignment {
		return none, dborderowner.ErrDenied
	}
	ctx, cancelCurrent := context.WithDeadline(ctx, currentUntil)
	defer cancelCurrent()
	if !a.matchesOrder(current.source, confirmed, initial) || confirmed.Accepted != order.Accepted ||
		*confirmed.Resources != resources || confirmed.ResourceEvidenceDigest != order.ResourceEvidenceDigest ||
		!initial && *confirmed.Publication != publication {
		return none, dborderowner.ErrDenied
	}
	observedAt := time.Now()
	until, _ := ctx.Deadline()
	if ctx.Err() != nil || !observedAt.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return nativeConfirmedOrder{order: confirmed, assignment: current, enrollment: provider.Enrollment,
		walGeneration: confirmedApproval.Generation, observedAt: observedAt.UTC(), validUntil: until.UTC()}, nil
}

func (a *NativePublicationAuthority) matchesOrder(source SourceOrder, order dborderowner.Order, initial bool) bool {
	if !initial {
		return a.matchesPublication(source, order)
	}
	return order.Publication == nil && order.Resources != nil && matchesAccepted(source, order.Accepted) &&
		!order.Accepted.AcceptedAt.After(time.Now()) && workloaddelivery.ValidMaterialDigest(order.ResourceEvidenceDigest) &&
		matchesScopedResources(a.profile.ClusterID, a.profile.ProviderNamespaceUID, *order.Resources)
}

type nativePublicationAssignment struct {
	source           SourceOrder
	id               string
	serviceAccountID string
	clientID         string
}

func (a *NativePublicationAuthority) readAssignment(ctx context.Context, key dborderowner.Key) (nativePublicationAssignment, time.Time, error) {
	var none nativePublicationAssignment
	if ctx.Err() != nil {
		return none, time.Time{}, dborderowner.ErrUnavailable
	}
	target, err := a.profile.ReadTarget(ctx, key.Scope)
	if err != nil {
		return none, time.Time{}, err
	}
	orders, err := projectTarget(target, key.Scope, a.subject, a.installation)
	if err != nil {
		return none, time.Time{}, err
	}
	index := slices.IndexFunc(orders, func(source SourceOrder) bool { return source.Key == key })
	if index == -1 {
		return none, time.Time{}, dborderowner.ErrNotFound
	}
	identity := target.GetLiveWorkloadIdentity()
	until := identity.GetExpiresAt().AsTime()
	if ctx.Err() != nil || !time.Now().Before(until) {
		return none, time.Time{}, dborderowner.ErrUnavailable
	}
	// Iori identifies this installation's active placement by its one canonical
	// workload target and assignment generation. projectTarget verified that
	// the returned target matched the installed workload pin.
	return nativePublicationAssignment{
		source: orders[index], id: target.GetProtectedTargets()[0].GetTargetId(),
		serviceAccountID: identity.GetServiceAccountId(), clientID: identity.GetClientId(),
	}, until, nil
}

func (a *NativePublicationAuthority) matchesPublication(source SourceOrder, order dborderowner.Order) bool {
	p := order.Publication
	// The original receipt describes the immutable order. Subsequent image
	// and scale revisions may still legitimately declare the same database.
	// Require a stable live revision across this read, just as the coordinator
	// does when it resumes a previously accepted order.
	return p != nil && order.Resources != nil && matchesAccepted(source, order.Accepted) &&
		p.Key == source.Key && p.AttemptID == order.Accepted.AttemptID && p.Resources == *order.Resources &&
		p.Resources.ClusterID == a.profile.ClusterID && p.Resources.NamespaceUID == a.profile.ProviderNamespaceUID && p.Vault == a.profile.Vault
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativePublicationObservation joins the immutable publication with the
// current workload assignment, federated identity, WAL approval and OpenBao
// endpoint identity.
type NativePublicationObservation struct {
	Publication              dborderowner.Publication `json:"publication"`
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
	profile      NativeDatabaseProviderProfileSession
	installation *installationWorkloadPin
	subject      string
	serverSPKI   [sha256.Size]byte
	readOrder    func(context.Context, dborderowner.Key) (dborderowner.Order, store.WALApproval, error)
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
	var none NativePublicationObservation
	if ctx == nil || ctx.Err() != nil || a == nil || a.readOrder == nil {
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

	order, approval, err := a.readOrder(ctx, key)
	if err != nil {
		return none, err
	}
	if approval.Generation == 0 || !a.matchesPublication(assignment.source, order) {
		return none, dborderowner.ErrDenied
	}
	provider, err := a.profile.ReadProvider(ctx)
	if err != nil {
		return none, err
	}
	publication := *order.Publication
	if !provider.Enrollment.Valid() || provider.Enrollment != publication.Enrollment {
		return none, dborderowner.ErrDenied
	}
	ctx, cancelProvider := context.WithDeadline(ctx, provider.ValidUntil)
	defer cancelProvider()
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}

	confirmed, confirmedApproval, err := a.readOrder(ctx, key)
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
	if !a.matchesPublication(current.source, confirmed) || confirmed.Accepted != order.Accepted || *confirmed.Publication != publication {
		return none, dborderowner.ErrDenied
	}
	observedAt := time.Now()
	until, _ := ctx.Deadline()
	if ctx.Err() != nil || !observedAt.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return NativePublicationObservation{
		Publication:              publication,
		AssignmentID:             current.id,
		AssignmentGeneration:     current.source.AssignmentGeneration,
		AssignmentRevision:       current.source.SpecRevision,
		WorkloadServiceAccountID: current.serviceAccountID,
		WorkloadClientID:         current.clientID,
		WALGeneration:            confirmedApproval.Generation,
		ObservedAt:               observedAt.UTC(),
		ValidUntil:               until.UTC(),
		ServerSPKISHA256:         a.serverSPKI,
	}, nil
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

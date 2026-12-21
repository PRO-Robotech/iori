// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	cnpgkube "github.com/PRO-Robotech/iori/internal/cnpgmetrics/kube"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// The SQL witness remains with the scoped owner. Status clients only receive
// the public observation. A migration needs the actual primary TLS identity.
type nativeBindingObservation struct {
	dbordereffect.OpenBaoBindingRead
	migrationPrimary string
	tlsValidUntil    time.Time
}

type nativeOrderObservation struct {
	dborderstatus.Observation
	snapshot         dborderowner.ProviderOrderStatus
	migrationPrimary string
	tlsValidUntil    time.Time
}

type nativeOrderStatusReader struct {
	authority   *NativePublicationAuthority
	readOrder   func(context.Context, dborderowner.Key) (dborderowner.ProviderOrderStatus, error)
	readBinding func(context.Context, dborderowner.ProviderOrderStatus) (nativeBindingObservation, error)
	readMetrics func(context.Context, cnpgkube.Target) (contract.Ownership, error)
	readLogs    func(context.Context, cnpgkube.Target) (contract.Ownership, error)
}

// DatabaseOrderStatusReader binds a read-only status reader to this owner and
// its installed provider. The caller must independently authorize the scoped
// request and keep the reader bound to the lifetime of this owner.
func (o *NativeOwner) DatabaseOrderStatusReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig,
	vaultAudience string,
) (dborderstatus.Reader, error) {
	reader, err := o.nativeOrderReader(config, probe, vaultAudience)
	if err != nil {
		return nil, err
	}
	return reader.read, nil
}

func (o *NativeOwner) nativeOrderReader(config NativeOwnerConfig, probe NativeDatabaseProviderProbeConfig,
	vaultAudience string,
) (nativeOrderStatusReader, error) {
	authority, err := o.PublicationAuthority(config, probe, vaultAudience)
	if err != nil {
		return nativeOrderStatusReader{}, err
	}
	readBinding, err := o.nativeOrderStatusBindingReader(config, probe)
	if err != nil {
		return nativeOrderStatusReader{}, err
	}
	reader := nativeOrderStatusReader{
		authority: authority, readOrder: o.registry.ReadProviderOrderStatus, readBinding: readBinding,
		readMetrics: config.CNPG.ReadCNPGMetricsOwnership,
		readLogs:    config.CNPG.ReadCNPGLogsOwnership,
	}
	return reader, nil
}

func (r nativeOrderStatusReader) read(ctx context.Context, basis dborderstatus.Basis) (dborderstatus.Observation, error) {
	result, err := r.observe(ctx, basis)
	return result.Observation, err
}

func (r nativeOrderStatusReader) observe(ctx context.Context, basis dborderstatus.Basis) (nativeOrderObservation, error) {
	var none nativeOrderObservation
	authority := r.authority
	if ctx == nil || ctx.Err() != nil || authority == nil || authority.profile.ReadTarget == nil || r.readOrder == nil {
		return none, dborderowner.ErrUnavailable
	}
	scope := dborderowner.Scope{InstallationID: basis.InstallationID, Address: basis.Address}
	key := dborderowner.Key{Scope: scope, RequestID: basis.RequestID}
	a := scope.Address
	if scope != authority.profile.Scope || basis.ControllerSubjectID != authority.subject ||
		basis.Class != spec.DatabaseClassPostgresSmall || !databaseidentity.ValidRequestID(key.RequestID) ||
		!databaseidentity.ValidSourceID(basis.SourceID) ||
		basis.SourceID != databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID) {
		return none, dborderowner.ErrDenied
	}

	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	assignment, identityUntil, err := authority.readAssignment(ctx, key)
	if err != nil {
		return none, safeError(err)
	}
	source := assignment.source
	if source.Class != basis.Class || source.SpecRevision != basis.Revision || source.SpecDigest != basis.SpecDigest ||
		source.ControllerSubjectID != basis.ControllerSubjectID || source.AssignmentGeneration != basis.AssignmentGeneration ||
		source.ProtectedTargetsDigest != basis.ProtectedTargetsDigest {
		return none, dborderowner.ErrDenied
	}
	ctx, cancelIdentity := context.WithDeadline(ctx, identityUntil)
	defer cancelIdentity()

	snapshot, err := r.readOrder(ctx, key)
	if err != nil {
		return none, safeError(err)
	}
	order := snapshot.Order
	accepted := order.Accepted
	if snapshot.WAL.Generation == 0 || !matchesAccepted(source, accepted) || accepted.AcceptedAt.After(time.Now()) {
		return none, dborderowner.ErrDenied
	}
	var binding nativeBindingObservation
	reason, until := dborderstatus.WaitingForResources, identityUntil
	switch {
	case order.Publication != nil:
		if r.readBinding == nil || snapshot.Stopped || !authority.matchesPublication(source, order) ||
			order.Publication.Binding.SourceID != basis.SourceID || !order.Publication.Enrollment.Valid() {
			return none, dborderowner.ErrUnavailable
		}
		binding, err = r.confirmLiveDatabaseBinding(ctx, snapshot)
		if err != nil {
			return none, err
		}
		until = binding.ValidUntil
		reason = dborderstatus.PostgreSQLReady
	case snapshot.Stopped:
		reason = dborderstatus.ProvisioningFailed
	case order.Resources != nil:
		if !matchesScopedResources(authority.profile.ClusterID, authority.profile.ProviderNamespaceUID, *order.Resources) ||
			!workloaddelivery.ValidMaterialDigest(order.ResourceEvidenceDigest) {
			return none, dborderowner.ErrDenied
		}
		reason = dborderstatus.WaitingForBinding
	}

	ctx, cancelObservation := context.WithDeadline(ctx, until)
	defer cancelObservation()
	var ownership *contract.Ownership
	readOwnership := r.readMetrics
	if dborderstatus.CNPGLogsRequested(ctx) {
		readOwnership = r.readLogs
	}
	if reason == dborderstatus.PostgreSQLReady && readOwnership != nil &&
		(dborderstatus.CNPGMetricsRequested(ctx) || dborderstatus.CNPGLogsRequested(ctx)) {
		target, err := cnpgkube.TargetFromPublication(*order.Publication, accepted.DecisionID)
		if err == nil {
			proof, err := readOwnership(ctx, target)
			if err == nil && target.Matches(proof) && proof.Valid(time.Now()) {
				ownership = &proof
			}
		}
	}
	current, err := r.readOrder(ctx, key)
	if err != nil {
		return none, safeError(err)
	}
	if !sameNativeOrderStatus(snapshot, current) {
		return none, dborderowner.ErrUnavailable
	}
	assignmentNow, identityNowUntil, err := authority.readAssignment(ctx, key)
	if err != nil {
		return none, safeError(err)
	}
	if assignmentNow != assignment {
		return none, dborderowner.ErrDenied
	}
	now := time.Now()
	deadline, _ := ctx.Deadline()
	freshUntil := minDeadline(deadline, identityNowUntil)
	if ctx.Err() != nil || !dborderstatus.FreshWindow(now, now, freshUntil) {
		return none, dborderowner.ErrUnavailable
	}
	if ownership != nil {
		ownership.FreshUntil = minDeadline(ownership.FreshUntil, freshUntil).UTC()
		if !ownership.Valid(now) {
			ownership = nil
		}
	}
	observed := dborderstatus.Observation{
		Basis: basis, AdmissionDecisionID: accepted.DecisionID, AdmissionSpecDigest: accepted.SpecDigest,
		AdmissionRevision: accepted.SpecRevision, AdmissionAssignmentGeneration: accepted.AssignmentGeneration,
		Reason: reason, ObservedAt: now.UTC(), FreshUntil: freshUntil.UTC(), SQLReachable: reason == dborderstatus.PostgreSQLReady,
	}
	if dborderstatus.CNPGLogsRequested(ctx) {
		observed.CNPGLogs = ownership
	} else {
		observed.CNPGMetrics = ownership
	}
	return nativeOrderObservation{Observation: observed, snapshot: snapshot, migrationPrimary: binding.migrationPrimary,
		tlsValidUntil: binding.tlsValidUntil}, nil
}

func (r nativeOrderStatusReader) confirmLiveDatabaseBinding(ctx context.Context, snapshot dborderowner.ProviderOrderStatus) (nativeBindingObservation, error) {
	started := time.Now()
	observation, err := r.readBinding(ctx, snapshot)
	now := time.Now()
	publication := snapshot.Order.Publication
	accepted := snapshot.Order.Accepted
	key := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	target := dbordereffect.OpenBaoBindingTarget{Vault: publication.Vault, Binding: publication.Binding}
	if err != nil || ctx.Err() != nil || observation.Query.Order != key || observation.Query.Target != target ||
		observation.Enrollment != publication.Enrollment || observation.Version != "1" || observation.CurrentVersion != "1" ||
		observation.Destroyed || !observation.DeletionTime.IsZero() || !observation.CredentialsVerified ||
		!workloaddelivery.ValidMaterialDigest(snapshot.BindingPayloadDigest) ||
		subtle.ConstantTimeCompare([]byte(observation.PayloadDigest), []byte(snapshot.BindingPayloadDigest)) != 1 ||
		observation.PublishedMaterialDigest != snapshot.BindingPublishedMaterialDigest ||
		observation.MeasuredAt.Before(started) || !dborderstatus.FreshWindow(observation.MeasuredAt, now, observation.ValidUntil) {
		return nativeBindingObservation{}, dborderowner.ErrUnavailable
	}
	return observation, nil
}

func sameNativeOrderStatus(first, last dborderowner.ProviderOrderStatus) bool {
	return first.WAL == last.WAL && first.Order.Accepted == last.Order.Accepted &&
		first.Order.ResourceEvidenceDigest == last.Order.ResourceEvidenceDigest &&
		equalStatusFact(first.Order.Resources, last.Order.Resources) &&
		equalStatusFact(first.Order.Publication, last.Order.Publication) &&
		first.Stopped == last.Stopped && first.FrozenPlan.Digest == last.FrozenPlan.Digest &&
		first.BindingPayloadDigest == last.BindingPayloadDigest && first.BindingPublishedMaterialDigest == last.BindingPublishedMaterialDigest
}

func equalStatusFact[T comparable](first, last *T) bool {
	if first == nil || last == nil {
		return first == last
	}
	return *first == *last
}

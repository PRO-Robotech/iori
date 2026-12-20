// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// DatabaseOrderStatusBasis binds an owner read to the current scoped declaration
// and active assignment. These are server-side selectors.
type DatabaseOrderStatusBasis struct {
	InstallationID string
	Address        store.Address

	RequestID, SourceID, Class, SpecDigest, ControllerSubjectID, ProtectedTargetsDigest string
	Revision, AssignmentGeneration                                                      int64
}

// DatabaseOrderStatusObservation is returned only by the installed, trusted
// owner reader. The reader verifies the signed original admission and its
// durable registry record. SQLReachable requires live SQL against the exact
// physical PostgreSQL order under this basis. The freshness window bounds
// both the owner observations and all live authority used to obtain them.
type DatabaseOrderStatusObservation struct {
	Basis                                            DatabaseOrderStatusBasis
	AdmissionDecisionID, AdmissionSpecDigest         string
	AdmissionRevision, AdmissionAssignmentGeneration int64
	Reason                                           string
	ObservedAt, FreshUntil                           time.Time
	SQLReachable                                     bool
}

type DatabaseOrderStatusReader func(context.Context, DatabaseOrderStatusBasis) (DatabaseOrderStatusObservation, error)

type databaseOrderAssignmentRepository interface {
	ReadAssignment(context.Context, store.Address) (store.AssignmentState, error)
}

type databaseOrderStatusReader struct {
	assignments databaseOrderAssignmentRepository
	read        DatabaseOrderStatusReader
}

func (s *Service) WithDatabaseOrderStatus(reader DatabaseOrderStatusReader) (*Service, error) {
	assignments, ok := s.repo.(databaseOrderAssignmentRepository)
	if !ok || reader == nil {
		return nil, errors.New("database order status requires an assignment repository and the owner reader")
	}
	enabled := *s
	enabled.databaseOrderStatus = &databaseOrderStatusReader{assignments: assignments, read: reader}
	return &enabled, nil
}

func (s *Service) ReadDatabaseOrderStatus(ctx context.Context, environmentID, requestID string) (dborderstatus.Status, error) {
	var result dborderstatus.Status
	caller, err := publicAttempt(ctx)
	if err != nil {
		return result, err
	}
	if !databaseidentity.ValidRequestID(requestID) {
		return result, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/requestId", "FORMAT", "invalid database request ID")
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, readEnvironment)
	if err != nil {
		return result, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return result, err
	}

	basis, readErr := s.databaseStatusBasis(ctx, address, requestID)
	var observation DatabaseOrderStatusObservation
	reason := dborderstatus.OwnerStatusNotConfigured
	if readErr == nil && s.databaseOrderStatus != nil {
		reason = dborderstatus.AssignmentUnavailable
		if basis.AssignmentGeneration > 0 {
			// Keep part of the public request budget for the closing reads.
			ownerCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			observation, err = s.databaseOrderStatus.read(ownerCtx, basis)
			ownerErr := ownerCtx.Err()
			cancel()
			if err != nil || ownerErr != nil {
				observation = DatabaseOrderStatusObservation{}
				reason = dborderstatus.OwnerStatusUnavailable
			} else {
				reason = ""
			}
			var current DatabaseOrderStatusBasis
			current, readErr = s.databaseStatusBasis(ctx, address, requestID)
			if readErr == nil && current != basis {
				readErr = apierror.Dependency()
			}
		}
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readEnvironment, ""); err != nil {
		return result, err
	}
	if ctx.Err() != nil {
		return result, apierror.Dependency()
	}
	if readErr != nil {
		return result, readErr
	}
	now := time.Now().UTC()
	result = dborderstatus.Status{
		EnvironmentID: environmentID, RequestID: basis.RequestID, SourceID: basis.SourceID,
		Class: basis.Class, Revision: basis.Revision, EvaluatedAt: now,
	}
	if reason == "" {
		reason = databaseObservedReason(observation, basis, now)
	}
	result.Reason = reason
	result.Phase, result.NextAction = dborderstatus.Condition(reason)
	if result.Phase != dborderstatus.Unknown {
		observedAt, freshUntil := observation.ObservedAt.UTC(), observation.FreshUntil.UTC()
		result.ObservedAt, result.FreshUntil = &observedAt, &freshUntil
	}
	return result, nil
}

func (s *Service) databaseStatusBasis(ctx context.Context, address store.Address, requestID string) (DatabaseOrderStatusBasis, error) {
	var basis DatabaseOrderStatusBasis
	var current *store.Snapshot
	if s.databaseOrderStatus == nil {
		env, snapshot, err := s.repo.ReadEnvironment(ctx, address)
		if err != nil {
			return basis, storageError(err)
		}
		if !env.Confirmed || env.Address != address {
			return basis, apierror.NotFound()
		}
		current = snapshot
	} else {
		state, err := s.databaseOrderStatus.assignments.ReadAssignment(ctx, address)
		if err != nil {
			return basis, storageError(err)
		}
		if state.Address != address {
			return basis, apierror.Dependency()
		}
		current = state.Current
		if active, latest := state.Active, state.Latest; active != nil && latest != nil &&
			active.Generation > 0 && active.Generation == latest.Generation && active.ActivatedAt != nil &&
			active.ControllerSubjectID == latest.ControllerSubjectID && active.TargetsDigest == latest.TargetsDigest &&
			sha256DigestPattern.MatchString(active.TargetsDigest) {
			basis.AssignmentGeneration = active.Generation
			basis.ControllerSubjectID = active.ControllerSubjectID
			basis.ProtectedTargetsDigest = active.TargetsDigest
		}
	}
	if current == nil {
		return basis, apierror.NotFound()
	}
	var declaration ioriv1.ApplicationSpec
	if protojson.Unmarshal(current.Spec, &declaration) != nil {
		return basis, apierror.Dependency()
	}
	orders := declaration.GetDatabaseRequests()
	index := slices.IndexFunc(orders, func(order *ioriv1.DatabaseRequest) bool { return order.GetId() == requestID })
	if index < 0 {
		return basis, apierror.NotFound()
	}
	basis.InstallationID, basis.Address, basis.RequestID = s.rules.DatabaseInstallationID, address, requestID
	basis.SourceID = databaseidentity.SourceID(basis.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, requestID)
	basis.Revision, basis.SpecDigest, basis.Class = current.Revision, current.Digest, orders[index].GetClass()
	if declaration.GetSchemaVersion() != "2" || current.NormalizationVersion < spec.Version4 ||
		basis.Class != spec.DatabaseClassPostgresSmall || basis.SourceID == "" || basis.Revision <= 0 ||
		!sha256DigestPattern.MatchString(basis.SpecDigest) {
		return DatabaseOrderStatusBasis{}, apierror.Dependency()
	}
	return basis, nil
}

func databaseObservedReason(observation DatabaseOrderStatusObservation, basis DatabaseOrderStatusBasis, now time.Time) string {
	phase, _ := dborderstatus.Condition(observation.Reason)
	if observation.Basis != basis || !jwsv1.ValidJTI(observation.AdmissionDecisionID) ||
		!sha256DigestPattern.MatchString(observation.AdmissionSpecDigest) ||
		observation.AdmissionRevision <= 0 || observation.AdmissionRevision > basis.Revision ||
		(observation.AdmissionRevision == basis.Revision && observation.AdmissionSpecDigest != basis.SpecDigest) ||
		observation.AdmissionAssignmentGeneration <= 0 || observation.AdmissionAssignmentGeneration > basis.AssignmentGeneration ||
		(phase != dborderstatus.Pending && phase != dborderstatus.Ready && phase != dborderstatus.Failed) ||
		(observation.SQLReachable != (phase == dborderstatus.Ready)) {
		return dborderstatus.OwnerEvidenceInvalid
	}
	if !dborderstatus.FreshWindow(observation.ObservedAt, now, observation.FreshUntil) {
		return dborderstatus.OwnerObservationStale
	}
	return observation.Reason
}

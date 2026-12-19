// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// TargetReader authenticates each private read as the service account and
// Account reported by BoundController.
type TargetReader interface {
	BoundController() (controllerID, accountID string)
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
}

type orderTarget struct {
	reader       TargetReader
	scope        dborderowner.Scope
	controllerID string
	accountID    string
	installation *installationWorkloadPin
}

func bindOrderTarget(reader TargetReader, scope dborderowner.Scope, controllerID, homeAccountID string,
	workload InstallationWorkloadTarget,
) (orderTarget, error) {
	address := scope.Address
	if reader == nil || !jwsv1.ValidID(controllerID) || !jwsv1.ValidID(scope.InstallationID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return orderTarget{}, dborderowner.ErrInvalid
	}
	target := orderTarget{reader: reader, scope: scope, controllerID: controllerID, accountID: address.AccountID}
	if homeAccountID != "" {
		if !jwsv1.ValidID(homeAccountID) || homeAccountID == address.AccountID {
			return orderTarget{}, dborderowner.ErrInvalid
		}
		pin, err := workload.pin()
		if err != nil {
			return orderTarget{}, err
		}
		target.accountID, target.installation = homeAccountID, pin
	} else if workload.TargetID != "" || workload.ComponentID != "" || len(workload.RequiredPlatforms) != 0 {
		return orderTarget{}, dborderowner.ErrInvalid
	}
	if err := target.checkController(); err != nil {
		return orderTarget{}, err
	}
	return target, nil
}

func (t orderTarget) checkController() error {
	controller, account := t.reader.BoundController()
	if controller != t.controllerID || account != t.accountID {
		return dborderowner.ErrDenied
	}
	return nil
}

// SourceOrder is a candidate from the saved declaration. It is input to the
// admission authority, distinct from its independently signed decision.
type SourceOrder struct {
	Key                    dborderowner.Key
	Class                  string
	ControllerSubjectID    string
	AssignmentGeneration   int64
	SpecRevision           int64
	SpecDigest             string
	ProtectedTargetsDigest string
}

// MatchesAdmission checks that a decision adds only valid admission IDs to the
// exact candidate. It does not verify the decision's signature or current policy.
func (s SourceOrder) MatchesAdmission(admission dborderowner.Admission) bool {
	return s == sourceOrder(admission) && jwsv1.ValidJTI(admission.AttemptID) && jwsv1.ValidJTI(admission.DecisionID)
}

func sourceOrder(admission dborderowner.Admission) SourceOrder {
	return SourceOrder{
		Key: admission.Key, Class: admission.Class, ControllerSubjectID: admission.ControllerSubjectID,
		AssignmentGeneration: admission.AssignmentGeneration, SpecRevision: admission.SpecRevision,
		SpecDigest: admission.SpecDigest, ProtectedTargetsDigest: admission.ProtectedTargetsDigest,
	}
}

// Discover returns immutable order candidates from the exact current target.
func (c *Coordinator) Discover(ctx context.Context) ([]SourceOrder, error) {
	return c.target.discover(ctx)
}

func (t orderTarget) read(ctx context.Context) (*ioriv1.ControllerTarget, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if err := t.checkController(); err != nil {
		return nil, err
	}
	target, err := t.reader.GetTarget(ctx, t.scope.Address.EnvironmentID)
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.NotFound, codes.Unauthenticated:
			return nil, dborderowner.ErrDenied
		default:
			return nil, dborderowner.ErrUnavailable
		}
	}
	if err := t.checkController(); err != nil {
		return nil, err
	}
	return target, nil
}

func (t orderTarget) discover(ctx context.Context) ([]SourceOrder, error) {
	target, err := t.read(ctx)
	if err != nil {
		return nil, err
	}
	return projectTarget(target, t.scope, "service_account:"+t.controllerID, t.installation)
}

func projectTarget(target *ioriv1.ControllerTarget, scope dborderowner.Scope, subject string,
	installation *installationWorkloadPin,
) ([]SourceOrder, error) {
	summary, current := target.GetTarget(), target.GetCurrent()
	address := summary.GetAddress()
	if target == nil || summary == nil || address == nil || scope.Address != (store.Address{
		AccountID: address.GetAccountId(), ProjectID: address.GetProjectId(), ApplicationID: address.GetApplicationId(),
		EnvironmentID: address.GetEnvironmentId(),
	}) || summary.GetGeneration() <= 0 {
		return nil, dborderowner.ErrUnavailable
	}
	if summary.GetMode() != "active" || target.GetPlanState() != "usable" {
		return nil, dborderowner.ErrDenied
	}
	if len(target.GetProtectedTargets()) == 0 || len(target.GetProtectedTargets()) > store.MaxFenceTargets {
		return nil, dborderowner.ErrUnavailable
	}
	protected := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, row := range target.GetProtectedTargets() {
		protected = append(protected, store.FenceTarget{Kind: row.GetKind(), TargetID: row.GetTargetId()})
	}
	canonical, targetsDigest, ok := store.CanonicalFenceTargets(protected)
	if !ok || !slices.Equal(canonical, protected) || targetsDigest != target.GetProtectedTargetsDigest() {
		return nil, dborderowner.ErrUnavailable
	}
	if installation != nil && !installation.matchesAssignment(target, canonical) {
		return nil, dborderowner.ErrDenied
	}
	if current == nil && summary.Revision == nil {
		return nil, nil
	}
	if current.GetRevision() <= 0 || current.GetRevision() != summary.GetRevision() || current.GetSpec() == nil ||
		len(current.ProtoReflect().GetUnknown()) != 0 || len(current.GetSpec().ProtoReflect().GetUnknown()) != 0 {
		return nil, dborderowner.ErrUnavailable
	}
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() || !proto.Equal(normalized.Spec, current.GetSpec()) {
		return nil, dborderowner.ErrUnavailable
	}
	if installation != nil && !installation.matchesWorkload(current, normalized) {
		return nil, dborderowner.ErrDenied
	}
	orders := make([]SourceOrder, 0, len(normalized.Spec.GetDatabaseRequests()))
	for _, order := range normalized.Spec.GetDatabaseRequests() {
		orders = append(orders, SourceOrder{
			Key: dborderowner.Key{Scope: scope, RequestID: order.GetId()}, Class: order.GetClass(), ControllerSubjectID: subject,
			AssignmentGeneration: summary.GetGeneration(), SpecRevision: current.GetRevision(),
			SpecDigest: normalized.Digest, ProtectedTargetsDigest: targetsDigest,
		})
	}
	return orders, nil
}

func (c *Coordinator) readOrderSource(ctx context.Context, requestID string) (SourceOrder, error) {
	orders, err := c.Discover(ctx)
	if err != nil {
		return SourceOrder{}, err
	}
	index := slices.IndexFunc(orders, func(source SourceOrder) bool { return source.Key.RequestID == requestID })
	if index == -1 {
		return SourceOrder{}, dborderowner.ErrNotFound
	}
	return orders[index], nil
}

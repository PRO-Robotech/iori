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

// TargetReader is the bound private controller client for the installed scope.
type TargetReader interface {
	BoundController() (controllerID, accountID string)
	GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error)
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
	return discoverTarget(ctx, c.config.Targets, c.config.Scope, c.config.ControllerID)
}

func discoverTarget(ctx context.Context, targets TargetReader, scope dborderowner.Scope, controller string) ([]SourceOrder, error) {
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	target, err := targets.GetTarget(ctx, scope.Address.EnvironmentID)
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
	return projectTarget(target, scope, "service_account:"+controller)
}

func projectTarget(target *ioriv1.ControllerTarget, scope dborderowner.Scope, subject string) ([]SourceOrder, error) {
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

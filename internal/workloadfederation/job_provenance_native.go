// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (o *JobApprovalObserver) liveJobEnrollment(ctx context.Context, run jobledger.ActiveRunQuery) (time.Time, error) {
	cfg := o.cfg
	address := cfg.Scope.Address
	target, err := cfg.LiveTargets.GetTarget(ctx, address.EnvironmentID)
	if ctx.Err() != nil {
		return time.Time{}, ErrApprovalUnavailable
	}
	if err != nil {
		switch status.Code(err) {
		case codes.NotFound, codes.PermissionDenied, codes.Unauthenticated:
			return time.Time{}, nil
		default:
			return time.Time{}, ErrApprovalUnavailable
		}
	}
	summary := target.GetTarget()
	actual := summary.GetAddress()
	pair := run.Gate.Pair
	inventory := target.GetProtectedTargets()
	if summary.GetMode() != "active" || target.GetPlanState() != "usable" ||
		summary.GetGeneration() != pair.Generation || summary.GetRevision() != pair.Revision || target.GetProtectedTargetsDigest() != pair.TargetsDigest ||
		(store.Address{AccountID: actual.GetAccountId(), ProjectID: actual.GetProjectId(), ApplicationID: actual.GetApplicationId(),
			EnvironmentID: actual.GetEnvironmentId()}) != address || len(inventory) != 1 ||
		inventory[0].GetKind() != "jobs" || inventory[0].GetTargetId() != cfg.Scope.TargetID {
		return time.Time{}, nil
	}
	current := target.GetCurrent()
	components, fingerprints := current.GetSpec().GetComponents(), current.GetComponentFingerprints()
	if current.GetRevision() != pair.Revision || len(components) != 1 || components[0].GetKind() != "job" ||
		components[0].GetComponentId() != cfg.ComponentID || components[0].GetRunKey() != run.Key.RunKey || len(fingerprints) != 1 ||
		fingerprints[0].GetComponentId() != cfg.ComponentID || fingerprints[0].GetFingerprint() != run.DefinitionDigest {
		return time.Time{}, nil
	}
	expires := liveEnrollmentExpiry(target, cfg.ClusterID, cfg.VaultAudience, cfg.ServiceAccountID, cfg.ClientID)
	if !time.Now().Before(expires) {
		return time.Time{}, nil
	}
	return expires, nil
}

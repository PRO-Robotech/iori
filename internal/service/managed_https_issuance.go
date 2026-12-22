// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/targetstate"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// attach runs after the service has repeated controller IAM, federation and
// assignment checks. The issuer status can be needed for reconciliation
// even when this target cannot obtain a new certificate. Only the automatic
// web profile is covered here. An explicit or public hostname needs its own
// domain authorization.
func (r *ManagedIssuerRead) attach(target *ioriv1.ControllerTarget) {
	if r == nil || r.Status == nil || target.GetLiveWorkloadIdentity() == nil || target.GetCurrent() == nil ||
		!target.GetLiveWorkloadIdentity().GetExpiresAt().AsTime().After(time.Now()) ||
		target.GetPlanState() != "usable" || target.GetTarget().GetMode() != "active" {
		return
	}
	issuer := r.Status
	if issuer.GetClusterId() != target.GetLiveWorkloadIdentity().GetClusterId() ||
		issuer.GetGeneration() != target.GetTarget().GetGeneration() || issuer.GetRevision() != target.GetCurrent().GetRevision() ||
		issuer.GetSpecDigest() != target.GetCurrent().GetSpecDigest() || issuer.GetProtectedTargetsDigest() != target.GetProtectedTargetsDigest() {
		return
	}
	target.ManagedHttpsIssuer = issuer
	address := target.GetTarget().GetAddress()
	parts := target.GetCurrent().GetSpec().GetComponents()
	if address == nil || !jwsv1.ValidID(r.InstallationID) || !jwsv1.ValidID(r.AssignmentID) || r.AssignmentDigest == "" ||
		!managedroute.BasePolicy(target, issuer.GetGeneration()) || len(parts) != 1 ||
		!managedroute.Automatic(parts[0]) || parts[0].GetComponentId() != issuer.GetComponentId() ||
		parts[0].GetSuspended() || targetstate.HasRetirements(target) {
		return
	}
	name := managedroute.Name(r.InstallationID, issuer.GetClusterId(), address.GetAccountId(), address.GetProjectId(),
		address.GetApplicationId(), address.GetEnvironmentId(), issuer.GetComponentId())
	target.ManagedHttpsIssuance = &ioriv1.ManagedHTTPSIssuance{
		AssignmentId: r.AssignmentID, AssignmentDigest: r.AssignmentDigest, RouteName: name, IssuerUid: issuer.GetIssuerUid(),
	}
}

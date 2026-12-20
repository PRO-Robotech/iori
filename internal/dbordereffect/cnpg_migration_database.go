// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ConfirmedMigrationDatabase projects only the confirmed coordinates of the
// owner's live read. The external registration version must not be inferred
// from the OpenBao KV version, the admission date or the publication date.
func ConfirmedMigrationDatabase(ns NamespaceTarget, status dborderowner.ProviderOrderStatus, version string) (CNPGMigrationDatabase, error) {
	var empty CNPGMigrationDatabase
	o := status.Order
	pub := o.Publication
	a := o.Accepted
	expected := dborderowner.EffectOrder{Key: a.Key, AttemptID: a.AttemptID, DecisionID: a.DecisionID}
	if status.Stopped || status.WAL.Generation == 0 || pub == nil || o.Resources == nil ||
		pub.Resources != *o.Resources || pub.Key != a.Key || pub.AttemptID != a.AttemptID || a.Key.Scope != ns.Scope ||
		!pub.Enrollment.Valid() || pub.Binding.LogicalVersion != "initial" || pub.Binding.Reference.Version != "1" ||
		!pub.Binding.Reference.Valid() || !workloaddelivery.ValidMaterialDigest(status.BindingPayloadDigest) ||
		!workloaddelivery.ValidMaterialDigest(o.ResourceEvidenceDigest) || status.FrozenPlan.Plan.Order != expected {
		return empty, dborderowner.ErrDenied
	}
	digest, err := dborderowner.CanonicalEffectPlanDigest(status.FrozenPlan.Plan)
	if err != nil || digest != status.FrozenPlan.Digest {
		return empty, dborderowner.ErrDenied
	}
	db := CNPGMigrationDatabase{Order: expected, Namespace: ns, Resources: pub.Resources,
		SourceID: pub.Binding.SourceID, RegisteredVersion: version, SourceRevision: pub.SourceRevision,
		SourceDigest: pub.SourceDigest, ProviderPlanDigest: digest}
	if !db.valid() {
		return empty, dborderowner.ErrDenied
	}
	return db, nil
}

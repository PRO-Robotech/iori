// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type DatabaseWorkloadIdentityReader interface {
	Check(context.Context, kubeobserve.ProfileIdentityQuery) error
}

// DatabaseWorkloadPreparationGrant identifies the live Kaname installation
// subject and client, accepted revision and every exact logical order version
// and key. The reference registry resolves the physical coordinates after the
// independent authorization decision.
type DatabaseWorkloadPreparationGrant struct {
	Scope                      workloaddelivery.Scope
	ServiceAccountID, ClientID string
	SpecDigest                 string
	Vault                      vaultkv.Endpoint
	Selectors                  []referencemeta.DatabaseWorkloadSelector
}

// AuthorizeDatabaseWorkloadPreparation must check the current workload grant
// for every selector in its complete installation and workload scope. It must
// bind the Kaname service account and client to that scope and may approve
// metadata only through this callback. ExpiresAt bounds the decision.
type AuthorizeDatabaseWorkloadPreparation func(context.Context, DatabaseWorkloadPreparationGrant) (allowed bool, expiresAt time.Time, err error)

type databasePreparationTarget struct {
	scope     statusevidence.Scope
	expiresAt time.Time
}

func (cfg DatabaseWorkloadApprovalConfig) approvePreparation(ctx context.Context, request referencemeta.DatabaseWorkloadCheck,
	result dborderowner.DatabaseWorkloadApproval,
) (dborderowner.DatabaseWorkloadApproval, error) {
	query := request.Query
	if request.Peer.Role != referencemeta.DatabaseProvisionerRole || !query.Scope.ValidForPreparation() ||
		!workloaddelivery.ValidMaterialDigest(query.PrepareSpecDigest) || !cfg.selectsWorkload(query) {
		return result, nil
	}
	if cfg.PreparationIdentity == nil || cfg.AuthorizePreparation == nil {
		return result, dborderowner.ErrUnavailable
	}
	before, err := cfg.readPreparationTarget(ctx, query)
	if err != nil || before.expiresAt.IsZero() {
		return result, err
	}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: cfg.ClusterID, AccountID: cfg.Key.Address.AccountID,
		ApplicationID: cfg.Key.Address.ApplicationID, NamespaceUID: kubeobserve.UID(cfg.NamespaceUID),
		ServiceAccountUID: kubeobserve.UID(cfg.ServiceAccountUID)}
	if match, err := cfg.checkPreparationIdentity(ctx, identity); err != nil || !match {
		return result, err
	}
	if before.expiresAt.Before(result.ExpiresAt) {
		result.ExpiresAt = before.expiresAt
	}
	if allowed, err := cfg.authorizePreparation(ctx, &result, query); err != nil || !allowed {
		return result, err
	}
	if match, err := cfg.checkPreparationIdentity(ctx, identity); err != nil || !match {
		return result, err
	}
	if cfg.registered {
		if allowed, err := cfg.authorizePreparation(ctx, &result, query); err != nil || !allowed {
			return result, err
		}
	}
	after, err := cfg.readPreparationTarget(ctx, query)
	if err != nil || before != after || !time.Now().Before(result.ExpiresAt) {
		return result, dborderowner.ErrUnavailable
	}
	result.Vault = cfg.DatabaseVault
	result.Slots = make([]dborderowner.ApprovedDatabaseSlot, len(query.Selectors))
	for i, selector := range query.Selectors {
		result.Slots[i].Selector = selector
	}
	return result, nil
}

func (cfg DatabaseWorkloadApprovalConfig) authorizePreparation(ctx context.Context, result *dborderowner.DatabaseWorkloadApproval,
	query referencemeta.DatabaseWorkloadQuery,
) (bool, error) {
	allowed, expiresAt, err := cfg.AuthorizePreparation(ctx, DatabaseWorkloadPreparationGrant{
		Scope: query.Scope, ServiceAccountID: cfg.ServiceAccountID, ClientID: cfg.ClientID,
		SpecDigest: query.PrepareSpecDigest, Vault: cfg.DatabaseVault, Selectors: slices.Clone(query.Selectors),
	})
	return checkGrantExpiry(ctx, result, allowed, expiresAt, err)
}

func (cfg DatabaseWorkloadApprovalConfig) checkPreparationIdentity(ctx context.Context, identity kubeobserve.ProfileIdentityQuery) (bool, error) {
	err := cfg.PreparationIdentity.Check(ctx, identity)
	if ctx.Err() != nil || (err != nil && !errors.Is(err, kubeobserve.ErrProfileIdentityMismatch)) {
		return false, dborderowner.ErrUnavailable
	}
	return err == nil, nil
}

func (cfg DatabaseWorkloadApprovalConfig) readPreparationTarget(ctx context.Context, query referencemeta.DatabaseWorkloadQuery) (databasePreparationTarget, error) {
	var result databasePreparationTarget
	target, err := cfg.Targets.GetTarget(ctx, cfg.Key.Address.EnvironmentID)
	if err != nil || ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	active, err := cfg.workloadTarget(target)
	if err != nil {
		return result, err
	}
	if active == nil || active.specDigest != query.PrepareSpecDigest ||
		query.Scope.AssignmentGeneration != strconv.FormatInt(active.scope.AssignmentGeneration, 10) ||
		query.Scope.Revision != strconv.FormatInt(active.scope.SpecRevision, 10) ||
		len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements() {
		return result, nil
	}
	expiry, selectors := active.enrollmentExpiry, active.database
	if !cfg.registered {
		expiry = cfg.enrollmentExpiry(target)
		selectors, err = deploymentrender.NativeDatabaseSelectors(target, cfg.ComponentID)
	}
	if expiry.IsZero() || err != nil || !sameDatabaseSelectors(selectors, query.Selectors) {
		return result, nil
	}
	return databasePreparationTarget{scope: active.scope, expiresAt: expiry}, nil
}

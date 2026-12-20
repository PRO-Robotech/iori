// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

// FindPublishedWorkloadOrder checks the precise publication already approved
// for delivery. It stays on the scoped metadata login and verifies the order
// and its native resource pin against the existing WAL-backed registry.
// Callers still have to authorize the entire live workload binding.
func (r *MetadataReader) FindPublishedWorkloadOrder(ctx context.Context, fact referencemeta.DatabaseWorkloadBinding) (Order, error) {
	if r == nil || r.store == nil || ctx == nil || !r.store.config.EnvironmentScoped || fact.Selector.Key != "dsn" {
		return Order{}, ErrInvalid
	}
	cfg := r.store.config
	publication, err := r.store.FindBinding(ctx, cfg.Scope, fact.Selector.SourceID, "initial")
	if err != nil {
		return Order{}, err
	}
	if !registeredSource(publication.Key, fact.Selector.SourceID) || publication.SourceDigest != fact.SourceDigest ||
		publication.SourceRevision != fact.SourceRevision || publication.Vault != cfg.Vault || publication.Vault != fact.Vault ||
		publication.Enrollment != fact.Enrollment || publication.Binding.Reference != fact.Reference ||
		publication.Resources.ClusterID != cfg.ClusterID || publication.Resources.NamespaceUID != cfg.NamespaceUID {
		return Order{}, ErrDenied
	}
	order, err := r.store.Find(ctx, publication.Key)
	if err != nil {
		return Order{}, err
	}
	if order.Publication == nil || *order.Publication != publication || order.Resources == nil ||
		*order.Resources != publication.Resources || order.Accepted.AttemptID != publication.AttemptID || ctx.Err() != nil {
		return Order{}, ErrUnavailable
	}
	return order, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// DatabaseReadAuthority resolves the exact, independently approved slots under
// the enrolled application identity. It cannot receive the application's
// OAuth token. Its result is local to one operation on the Guard.
type DatabaseReadAuthority func(context.Context, workloadgrant.Approval, workloaddelivery.Reference, []string, []string) (DatabaseReadPermit, error)

// Read may mint a single-use data credential only after durable consumption
// of the signed attempt. It must return values in the requested key order.
type DatabaseReadPermit struct {
	ValidUntil time.Time
	Read       func(context.Context) ([]string, error)
}

// NewNativeDatabaseWorkloadHandler installs the database branch of an
// existing native Deployment guard. The logical mount selects the branch.
// The authority alone maps the enrolled Environment to its physical mount.
func NewNativeDatabaseWorkloadHandler(cfg Config, verifier *workloadgrant.Verifier, resolve NativeWorkloadScopeResolver,
	newAuthority func(workloadgrant.Approval) (Authority, func(), error), attempts AttemptConsumer, authorize DatabaseReadAuthority,
) (*WorkloadHandler, error) {
	if resolve == nil || newAuthority == nil || !validDatabaseRoute(cfg, authorize) {
		return nil, errRouteConfig
	}
	h, err := newWorkloadHandler(cfg, verifier, attempts)
	if err != nil {
		return nil, err
	}
	h.native = &nativeWorkloadAccess{verifier: verifier, resolve: resolve, newAuthority: newAuthority}
	h.database, h.upstream = authorize, nil
	return h, nil
}

func validDatabaseRoute(cfg Config, authorize DatabaseReadAuthority) bool {
	return authorize != nil && cfg.Endpoint.Namespace == "" && cfg.OpenBao == nil
}

// NewScopedDatabaseWorkloadHandler keeps the fixed Job observer and its
// admission proof. Only the database data broker may access the child store.
func NewScopedDatabaseWorkloadHandler(cfg Config, authority Authority, verifier WorkloadProofVerifier,
	projection ScopedWorkloadProjectionReader, attempts AttemptConsumer, authorize DatabaseReadAuthority,
) (*WorkloadHandler, error) {
	if !validDatabaseRoute(cfg, authorize) {
		return nil, errRouteConfig
	}
	h, err := NewScopedWorkloadHandler(cfg, authority, verifier, projection, attempts)
	if err != nil {
		return nil, err
	}
	h.database, h.upstream = authorize, nil
	return h, nil
}

// NewDatabaseWorkloadHandler uses an independently verified local projection.
func NewDatabaseWorkloadHandler(cfg Config, authority Authority, verifier WorkloadProofVerifier,
	projection WorkloadProjectionReader, attempts AttemptConsumer, authorize DatabaseReadAuthority,
) (*WorkloadHandler, error) {
	if !validDatabaseRoute(cfg, authorize) {
		return nil, errRouteConfig
	}
	h, err := NewWorkloadHandler(cfg, authority, verifier, projection, attempts)
	if err != nil {
		return nil, err
	}
	h.database, h.upstream = authorize, nil
	return h, nil
}

func (h *WorkloadHandler) matchesBindingProof(ref workloaddelivery.Reference, digests []string) bool {
	if h.database == nil {
		return len(digests) == 0
	}
	if ref.Version != "1" || len(digests) == 0 || len(digests) > 32 {
		return false
	}
	for i, value := range digests {
		if !workloaddelivery.ValidMaterialDigest(value) || (i > 0 && digests[i-1] >= value) {
			return false
		}
	}
	return true
}

func (h *WorkloadHandler) databasePermit(ctx context.Context, req workloadgrant.Request) (DatabaseReadPermit, error) {
	permit, err := h.database(ctx, req.Approval, req.Reference, slices.Clone(req.Keys), slices.Clone(req.DatabaseBindingDigests))
	if err != nil || ctx.Err() != nil || permit.Read == nil || !time.Now().Before(permit.ValidUntil) {
		return DatabaseReadPermit{}, vaultkv.ErrUnavailable
	}
	if req.Deadline.Before(permit.ValidUntil) {
		permit.ValidUntil = req.Deadline
	}
	return permit, nil
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// NativeWorkloadScopeResolver independently admits an exact live scope for the
// signed approval. A missing projection with no error means the scope was denied.
// The projection must freshly confirm the full approval and keys before use.
type NativeWorkloadScopeResolver func(context.Context, workloadgrant.Approval) (NativeWorkloadScope, error)

type NativeWorkloadScope struct {
	Projection WorkloadProjectionReader
	Close      func()
}

type nativeWorkloadAccess struct {
	verifier     *workloadgrant.Verifier
	resolve      NativeWorkloadScopeResolver
	newAuthority func(workloadgrant.Approval) (Authority, func(), error)
}

// NewNativeWorkloadHandler installs a Deployment guard that admits one selected
// OAuth service account client per request. The two token checks and credential
// handoff use the same request-local authority.
func NewNativeWorkloadHandler(cfg Config, verifier *workloadgrant.Verifier, resolve NativeWorkloadScopeResolver,
	newAuthority func(workloadgrant.Approval) (Authority, func(), error), attempts AttemptConsumer,
) (*WorkloadHandler, error) {
	if cfg.OpenBao == nil || resolve == nil || newAuthority == nil {
		return nil, errRouteConfig
	}
	handler, err := newWorkloadHandler(cfg, verifier, attempts)
	if err != nil {
		return nil, err
	}
	handler.native = &nativeWorkloadAccess{verifier: verifier, resolve: resolve, newAuthority: newAuthority}
	return handler, nil
}

func (n *nativeWorkloadAccess) open(ctx context.Context, metadata workloadgrant.VerifiedSignedMetadata) (workloadAccess, func(), error) {
	approval := metadata.Approval()
	if !approval.MatchesJob("") {
		return workloadAccess{}, nil, errIAMDenied
	}
	scope, err := n.resolve(ctx, approval)
	if err != nil || ctx.Err() != nil {
		return workloadAccess{}, scope.Close, vaultkv.ErrUnavailable
	}
	if !concrete(scope.Projection) {
		return workloadAccess{}, scope.Close, errIAMDenied
	}
	authority, closeAuthority, err := n.newAuthority(approval)
	closeScope := func() {
		if closeAuthority != nil {
			closeAuthority()
		}
		if scope.Close != nil {
			scope.Close()
		}
	}
	if err != nil || !validWorkloadAuthority(authority) {
		return workloadAccess{}, closeScope, vaultkv.ErrUnavailable
	}
	return workloadAccess{authority: authority, confirmRead: func(ctx context.Context, req workloadgrant.Request, _ string) (bool, error) {
		if req.Approval != approval {
			return false, nil
		}
		req.Keys = slices.Clone(req.Keys)
		return scope.Projection.ConfirmWorkloadRead(ctx, req, metadata.ProofDigest())
	}}, closeScope, nil
}

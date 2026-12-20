// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// NativeWorkloadScopeResolver independently admits an exact live scope for the
// signed approval. A missing projection with no error means the scope was denied.
// The projection must freshly confirm the full approval and keys before use.
type NativeWorkloadScopeResolver func(context.Context, workloadgrant.Approval) (NativeWorkloadScope, error)

// NativeWorkloadProjection returns the expiry of the independently observed
// enrollment. A zero expiry denies the read.
type NativeWorkloadProjection func(context.Context, workloadgrant.Request, string) (time.Time, error)

type NativeWorkloadScope struct {
	Projection NativeWorkloadProjection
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

type nativeSelection struct {
	authority Authority
	observe   func(context.Context, workloadgrant.Request) (time.Time, error)
}

func (n *nativeWorkloadAccess) open(ctx context.Context, metadata workloadgrant.VerifiedSignedMetadata) (nativeSelection, func(), error) {
	approval := metadata.Approval()
	if !approval.MatchesJob("") && (!n.verifier.AllowsNativeJobs() || !approval.MatchesJob("native-jobs")) {
		return nativeSelection{}, nil, errIAMDenied
	}
	scope, err := n.resolve(ctx, approval)
	if err != nil || ctx.Err() != nil {
		return nativeSelection{}, scope.Close, vaultkv.ErrUnavailable
	}
	if scope.Projection == nil {
		return nativeSelection{}, scope.Close, errIAMDenied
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
		return nativeSelection{}, closeScope, vaultkv.ErrUnavailable
	}
	return nativeSelection{authority: authority, observe: func(ctx context.Context, req workloadgrant.Request) (time.Time, error) {
		if req.Approval != approval {
			return time.Time{}, nil
		}
		req.Keys = slices.Clone(req.Keys)
		req.DatabaseBindingDigests = slices.Clone(req.DatabaseBindingDigests)
		return scope.Projection(ctx, req, metadata.ProofDigest())
	}}, closeScope, nil
}

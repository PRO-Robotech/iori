// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const openBaoCurrentAuditProjectionPath = "/internal/iori/v1/openbao-current-audit-projection"

type openBaoCurrentAuditProjectionResponse struct {
	Nonce  string                                  `json:"nonce"`
	ReadID string                                  `json:"readId"`
	Facts  dbordereffect.OpenBaoCurrentAuditResult `json:"facts"`
}

type openBaoCurrentAuditProjection func(context.Context, assignmentOpenBaoV2ControlProof) (openBaoCurrentAuditProjectionResponse, error)

func currentOpenBaoAuditProjector(installation, device string, public ed25519.PublicKey,
	project func(context.Context, dbordereffect.OpenBaoCurrentAuditQuery) (dbordereffect.OpenBaoCurrentAuditResult, error),
) openBaoCurrentAuditProjection {
	return func(ctx context.Context, proof assignmentOpenBaoV2ControlProof) (openBaoCurrentAuditProjectionResponse, error) {
		var none openBaoCurrentAuditProjectionResponse
		q, result, now := proof.Request, proof.DatabaseBindingControlResult, time.Now()
		if q.Kind != kindidentity.DatabaseBindingRevalidate || q.Key.Scope.InstallationID != installation || !q.Valid(now) ||
			result == nil || !result.Revalidated || !result.Verify(q, public, now) || !q.Revalidate.Verify(public, now) {
			return none, dborderowner.ErrDenied
		}
		request := q.Revalidate.Request
		if request.Purpose != kindidentity.DatabaseCurrentBindingAudit || request.AuditRead == nil {
			return none, dborderowner.ErrDenied
		}
		target, read := request.Target, *request.AuditRead
		role, err := kindidentity.DatabaseCurrentBindingValuesRole(target)
		if err != nil {
			return none, dborderowner.ErrDenied
		}
		ctx, stop := context.WithDeadline(ctx, result.ValidUntil)
		defer stop()
		facts, err := project(ctx, dbordereffect.OpenBaoCurrentAuditQuery{
			Source: dbordereffect.OpenBaoAuditSource{Vault: target.Vault, DeviceID: device, DeviceEpoch: read.DeviceEpoch,
				NamespaceID: target.Enrollment.NamespaceID, MountAccessor: target.Enrollment.MountAccessor},
			Order: target.Order, Target: dbordereffect.OpenBaoBindingTarget{Vault: target.Vault, Binding: target.Binding},
			Read: read, ReaderRole: role,
		})
		if err != nil {
			return none, err
		}
		if ctx.Err() != nil || !time.Now().Before(result.ValidUntil) {
			return none, dborderowner.ErrUnavailable
		}
		return openBaoCurrentAuditProjectionResponse{Nonce: q.Nonce, ReadID: read.RequestID, Facts: facts}, nil
	}
}

func (r *assignmentDatabaseOpenBaoAuditReader) readCurrent(ctx context.Context, query dbordereffect.OpenBaoCurrentHashQuery,
	proof assignmentOpenBaoV2ControlProof,
) (dbordereffect.OpenBaoCurrentHashes, error) {
	var none dbordereffect.OpenBaoCurrentHashes
	started := time.Now().UTC()
	ctx, stop := context.WithDeadline(ctx, proof.ValidUntil)
	defer stop()
	var reply openBaoCurrentAuditProjectionResponse
	if err := postAssignmentOpenBaoV2(ctx, r.current, proof, &reply); err != nil || ctx.Err() != nil ||
		reply.Nonce != proof.Request.Nonce || reply.ReadID != query.NativeRead.RequestID ||
		reply.Facts.ObservedAt.Before(started) || reply.Facts.ObservedAt.After(time.Now()) ||
		!time.Now().Before(proof.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoCurrentHashes{Query: query, CreatedAt: reply.Facts.CreatedAt,
		CreatedTimeHash: reply.Facts.CreatedTimeHash, CAHash: reply.Facts.CAHash, DSNHash: reply.Facts.DSNHash,
		MeasuredAt: reply.Facts.ObservedAt, ExpiresAt: proof.ValidUntil}, nil
}

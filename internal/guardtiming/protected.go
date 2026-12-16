// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package guardtiming

import (
	"context"
	"log/slog"
	"time"
)

// ProtectedStep is a closed vocabulary. Never pass identities, backend errors,
// request data or credential material from the protected route to a logger.
type ProtectedStep uint8

const (
	APISnapshot ProtectedStep = iota
	APIRetain
	APIProjection
	APICredential
	APIPrimary
	APIRegistration
	APIDispatchSnapshot
	APISignature
	APIHandoff
	APIRoute
	OwnerCandidate
	OwnerACL
	OwnerRecheck
	OwnerHead
	OwnerDeadline
	GuardCredential
	GuardAuthorization
	GuardProjection
	GuardConsume
	GuardHandoff
	GuardOpenBao
	protectedStepCount
)

var protectedSteps = [protectedStepCount]string{
	"api_snapshot", "api_retain", "api_projection", "api_credential", "api_primary",
	"api_registration", "api_dispatch_snapshot", "api_signature", "api_handoff", "api_route",
	"owner_candidate", "owner_acl", "owner_recheck", "owner_head", "owner_deadline",
	"guard_credential", "guard_authorization", "guard_projection", "guard_consume",
	"guard_handoff", "guard_openbao",
}

// ProtectedFailure measures elapsed time within the current component and the
// remaining local budget. It cannot extend a proof or change an HTTP response.
func ProtectedFailure(ctx context.Context, step ProtectedStep, started time.Time) {
	if step >= protectedStepCount {
		return
	}
	now := time.Now()
	deadline, bounded := ctx.Deadline()
	outcome := Unavailable
	switch ctx.Err() {
	case context.Canceled:
		outcome = Canceled
	case context.DeadlineExceeded:
		outcome = Deadline
	}
	// A request context may itself carry ambient identifying log fields.
	slog.Default().LogAttrs(context.Background(), slog.LevelWarn, "Iori protected Vault request failed",
		slog.String("stage", protectedSteps[step]), slog.String("outcome", outcomeNames[outcome]),
		slog.Int64("elapsed_us", micros(now.Sub(started))), slog.Bool("bounded", bounded),
		slog.Int64("remaining_us", micros(deadline.Sub(now))))
}

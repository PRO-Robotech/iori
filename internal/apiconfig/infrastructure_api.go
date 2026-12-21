// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
)

// Each waiting operation accepts exactly one controller result on its own
// stream. There is no cached permit, shared response file or network port.
func publishedInfrastructure(ctx context.Context, tasks *controlpull.Queue, q infrastructureRequest, confirm controlpull.Confirm) (infrastructureResult, error) {
	var result infrastructureResult
	if tasks == nil || ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return result, dborderowner.ErrInvalid
	}
	reply, err := tasks.Exchange(ctx, raw, confirm)
	if err != nil || ctx.Err() != nil || !decodeDatabaseOwnerPacket(reply, &result) ||
		result.Operation != q.Operation || result.Serving != q.ServingPin ||
		(result.Deployment != nil) != (q.Operation == controlDeployment) ||
		(result.Deployment != nil && result != (infrastructureResult{Operation: controlDeployment, Deployment: result.Deployment})) {
		return infrastructureResult{}, dborderowner.ErrUnavailable
	}
	return result, nil
}

func (a *cnpgKindWriterFenceAuthority) reconcile(ctx context.Context, q infrastructureRequest) (infrastructureResult, error) {
	if a.lifetime.Err() != nil || a.servingPin == ([sha256.Size]byte{}) {
		return infrastructureResult{}, dborderowner.ErrUnavailable
	}
	q.ServingPin = a.servingPin
	var confirmed dbordereffect.CNPGWriterGuardFenceInterval
	var confirm controlpull.Confirm
	if q.Operation == controlFence {
		if a.confirmInterval == nil {
			return infrastructureResult{}, dborderowner.ErrDenied
		}
		confirm = func(ctx context.Context, installation string, fingerprint [sha256.Size]byte) (string, time.Time, time.Time, error) {
			if installation != "iori-mvp" || fingerprint == ([sha256.Size]byte{}) || ctx.Err() != nil || a.lifetime.Err() != nil {
				return "", time.Time{}, time.Time{}, dborderowner.ErrDenied
			}
			id, since, until, err := a.confirmInterval(ctx, installation, fingerprint)
			if err != nil || !jwsv1.ValidJTI(id) || since.IsZero() || !since.Before(until) {
				return "", time.Time{}, time.Time{}, dborderowner.ErrUnavailable
			}
			confirmed = dbordereffect.CNPGWriterGuardFenceInterval{
				Mechanism: dbordereffect.CNPGWriterGuardOperationalFence, ID: id,
				ActiveSince: since.UTC(), ValidUntil: until.UTC(),
			}
			return id, since, until, nil
		}
	}
	out, err := publishedInfrastructure(ctx, a.tasks, q, confirm)
	if err != nil || a.lifetime.Err() != nil {
		return infrastructureResult{}, dborderowner.ErrUnavailable
	}
	// On success Exchange has received the result from the same goroutine
	// that ran confirm. A canceled exchange never reads its pending receipt.
	if q.Operation == controlFence {
		if confirmed.ID == "" || out.Fence == nil || out.Fence.Observation.Interval != confirmed {
			return infrastructureResult{}, dborderowner.ErrDenied
		}
		observation := out.Fence.Observation
		if observation.ObservedAt.Before(confirmed.ActiveSince) || !observation.ObservedAt.Before(confirmed.ValidUntil) ||
			!time.Now().Before(confirmed.ValidUntil) {
			return infrastructureResult{}, dborderowner.ErrDenied
		}
	}
	return out, nil
}

func (r infrastructureResult) clientPins() (cnpgProjectionClientPins, error) {
	var zero [sha256.Size]byte
	if r.Reader == zero || r.Verifier == zero || r.Reader == r.Verifier ||
		r.Reader == r.Serving || r.Verifier == r.Serving || r.Reader == r.Target || r.Verifier == r.Target {
		return cnpgProjectionClientPins{}, dborderowner.ErrDenied
	}
	return cnpgProjectionClientPins{reader: r.Reader, verifier: r.Verifier}, nil
}

func (a *cnpgKindWriterFenceAuthority) qualificationClientPins(ctx context.Context) (cnpgProjectionClientPins, error) {
	observed, err := a.reconcile(ctx, infrastructureRequest{Operation: controlPins})
	if err != nil {
		return cnpgProjectionClientPins{}, err
	}
	return observed.clientPins()
}

func (a *cnpgKindWriterFenceAuthority) guardStatePeer(ctx context.Context) (cnpgGuardStatePeer, error) {
	var zero cnpgGuardStatePeer
	observed, err := a.reconcile(ctx, infrastructureRequest{Operation: controlGuard})
	if err != nil {
		return zero, err
	}
	pins, err := observed.clientPins()
	if err != nil || observed.Epoch == nil || observed.Target == ([sha256.Size]byte{}) || observed.Target == a.servingPin {
		return zero, dborderowner.ErrDenied
	}
	if _, err := observed.Epoch.verifiedStart(a.profile); err != nil {
		return zero, dborderowner.ErrDenied
	}
	lease, e1 := decodeProofKey(a.profile.LeasePublicKey)
	audit, e2 := decodeProofKey(a.profile.AuditPublicKey)
	capture, e3 := decodeProofKey(a.profile.CapturePublicKey)
	if e1 != nil || e2 != nil || e3 != nil || lease.Equal(audit) || audit.Equal(capture) || lease.Equal(capture) {
		return zero, dborderowner.ErrDenied
	}
	return cnpgGuardStatePeer{epoch: *observed.Epoch, targetPin: observed.Target, clients: pins, leaseKey: lease, auditKey: audit, captureKey: capture}, nil
}

func publishedVictoriaTenant(tasks *controlpull.Queue, uid string) observabilityhttp.TenantResolver {
	return func(ctx context.Context, address store.Address) (observationregistry.Tenant, bool, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		out, err := publishedInfrastructure(ctx, tasks, infrastructureRequest{Operation: controlTenant,
			RegistryUID: uid, Account: address.AccountID, Project: address.ProjectID, Application: address.ApplicationID}, nil)
		if err != nil || (out.Found && (out.Tenant.AccountID == 0 || out.Tenant.ProjectID == 0)) ||
			(!out.Found && out.Tenant != (observationregistry.Tenant{})) {
			return observationregistry.Tenant{}, false, observabilityhttp.ErrUnavailable
		}
		return out.Tenant, out.Found, nil
	}
}

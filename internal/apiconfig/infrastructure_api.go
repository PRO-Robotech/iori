// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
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
		result.Operation != q.Operation || result.Serving != q.ServingPin {
		return infrastructureResult{}, dborderowner.ErrUnavailable
	}
	return result, nil
}

func (a *cnpgKindWriterFenceAuthority) reconcile(ctx context.Context, q infrastructureRequest) (infrastructureResult, error) {
	if a.lifetime.Err() != nil || a.servingPin == ([sha256.Size]byte{}) {
		return infrastructureResult{}, dborderowner.ErrUnavailable
	}
	q.ServingPin = a.servingPin
	var confirm controlpull.Confirm
	if q.Operation == controlFence {
		if a.confirmInterval == nil {
			return infrastructureResult{}, dborderowner.ErrDenied
		}
		confirm = func(ctx context.Context, installation string, fingerprint [sha256.Size]byte) (string, time.Time, time.Time, error) {
			if installation != "iori-mvp" || fingerprint == ([sha256.Size]byte{}) || ctx.Err() != nil || a.lifetime.Err() != nil {
				return "", time.Time{}, time.Time{}, dborderowner.ErrDenied
			}
			return a.confirmInterval(ctx, installation, fingerprint)
		}
	}
	out, err := publishedInfrastructure(ctx, a.tasks, q, confirm)
	if err != nil || a.lifetime.Err() != nil {
		return infrastructureResult{}, dborderowner.ErrUnavailable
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
	if err != nil || observed.Epoch == nil || observed.Epoch.APIServer != a.profile.APIServer ||
		observed.Epoch.Node.Name != a.profile.ControlPlaneNode || observed.Target == ([sha256.Size]byte{}) ||
		observed.Target == a.servingPin {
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

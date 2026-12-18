// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"net/http"
	"strings"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type managedHTTPSUpdateLease struct {
	attempt kubeobserve.ManagedHTTPSUpdateAttempt
	actor   kubeobserve.PreparedWorkloadCreateActor
	ctx     context.Context
}

// BeginUpdate arms one port change for the same projected token that the
// writer will use against kube-apiserver. No UID needs to be recovered after
// UPDATE: the journal already owns the object and PATCH tests its version.
func (h *ManagedHTTPSAdmission) BeginUpdate(ctx context.Context, a kubeobserve.ManagedHTTPSUpdateAttempt) (func(), error) {
	if h == nil || h.config.ResolveAuthorizedUpdate == nil || !managedHTTPSWriterContext(ctx) || !a.Valid() ||
		a.InstallationID != h.config.InstallationID || a.ClusterID != h.config.ClusterID {
		return nil, kubeobserve.ErrInvalidConfig
	}
	deadline, _ := ctx.Deadline()
	if !deadline.Equal(a.DispatchBefore) || deadline.Sub(h.now()) > managedHTTPSDispatchWindow {
		return nil, kubeobserve.ErrInvalidConfig
	}
	key := managedHTTPSAdmissionKey{kind: a.Kind, namespace: a.Address.AccountID, name: a.Name}
	h.mu.Lock()
	defer h.mu.Unlock()
	actor, ok := h.credentials[ctx]
	if !ok || actor.CredentialID == "" || h.active[key] != nil || h.updates[key] != nil ||
		ctx.Err() != nil || !h.now().Before(deadline) {
		return nil, kubeobserve.ErrManagedHTTPSPending
	}
	lease := &managedHTTPSUpdateLease{attempt: a, actor: actor, ctx: ctx}
	h.updates[key] = lease
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.updates[key] == lease {
			delete(h.updates, key)
		}
	}, nil
}

func (h *ManagedHTTPSAdmission) evaluateUpdate(ctx context.Context, req nativeCreateRequest) response {
	out := response{UID: req.UID}
	if req.DryRun || req.SubResource != "" || req.RequestSub != "" || len(req.Options.DryRun) != 0 ||
		(req.RequestKind != nil && *req.RequestKind != req.Kind) || (req.RequestRes != nil && *req.RequestRes != req.Resource) ||
		req.Options.APIVersion != "meta.k8s.io/v1" || req.Options.Kind != "UpdateOptions" ||
		req.Options.FieldManager != kubeobserve.ManagedHTTPSUpdateFieldManager || req.Options.FieldValidation != "Strict" {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "unsupported managed HTTPS UPDATE"}
		return out
	}
	if req.User.Username != h.config.Writer.Username || req.User.UID != h.config.Writer.UID {
		out.Status = denied("managed HTTPS UPDATE requires the installed writer")
		return out
	}
	key := managedHTTPSAdmissionKey{kind: req.Kind.Kind, namespace: req.Namespace, name: req.Name}
	h.mu.Lock()
	lease := h.updates[key]
	ready := h.updateReady(ctx, lease)
	h.mu.Unlock()
	if !ready || !req.User.matches(lease.actor) {
		out.Status = denied("managed HTTPS UPDATE requires the prepared writer credential")
		return out
	}
	a := lease.attempt
	group, version, grouped := strings.Cut(a.APIVersion, "/")
	if !grouped {
		group, version = "", a.APIVersion
	}
	if req.Kind != (groupVersionKind{Group: group, Version: version, Kind: a.Kind}) ||
		req.Resource != (groupVersionResource{Group: group, Version: version, Resource: a.Resource}) {
		out.Status = denied("managed HTTPS UPDATE names a different resource")
		return out
	}
	ctx, cancel := context.WithDeadline(ctx, a.DispatchBefore)
	defer cancel()
	plan, err := h.config.ResolveAuthorizedUpdate(ctx, a)
	if err != nil || plan == nil || ctx.Err() != nil {
		out.Status = managedHTTPSUpdateUnavailable()
		return out
	}
	if plan.CheckUpdateAdmission(a, req.OldObject, req.Object) != nil {
		out.Status = denied("managed HTTPS UPDATE differs from the prepared port change")
		return out
	}
	if h.config.CheckWorkload(ctx, plan) != nil || ctx.Err() != nil {
		out.Status = managedHTTPSUpdateUnavailable()
		return out
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.updates[key] != lease || !h.updateReady(ctx, lease) {
		out.Status = managedHTTPSUpdateUnavailable()
		return out
	}
	delete(h.updates, key)
	out.Allowed = true
	return out
}

func (h *ManagedHTTPSAdmission) updateReady(ctx context.Context, lease *managedHTTPSUpdateLease) bool {
	return lease != nil && lease.ctx.Err() == nil && ctx.Err() == nil && h.now().Before(lease.attempt.DispatchBefore)
}

func managedHTTPSUpdateUnavailable() *status {
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "managed HTTPS UPDATE authority is unavailable"}
}

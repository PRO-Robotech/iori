// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"reflect"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// WriterCredentials is the Kubernetes credential callback for the same
// writer that uses BeginCreate. The writer uses one bounded operation context
// for credential selection and arming. Keep only the actor's identity until
// that context ends so a projected token rotation cannot change a dispatch.
func (h *ManagedHTTPSAdmission) WriterCredentials(ctx context.Context) (string, error) {
	if h == nil || !managedHTTPSWriterContext(ctx) {
		return "", kubeobserve.ErrInvalidConfig
	}
	credential, err := h.config.WriterCredential(ctx)
	if err != nil || ctx.Err() != nil {
		return "", kubeobserve.ErrManagedHTTPSPending
	}
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	pinned := h.config.Writer
	if pinned.CredentialID == "" {
		pinned.CredentialID = actor.CredentialID
	}
	if err != nil || actor != pinned {
		return "", kubeobserve.ErrInvalidConfig
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil {
		return "", kubeobserve.ErrManagedHTTPSPending
	}
	if current, exists := h.credentials[ctx]; exists {
		if current != actor {
			return "", kubeobserve.ErrManagedHTTPSPending
		}
		return credential, nil
	}
	h.credentials[ctx] = actor
	context.AfterFunc(ctx, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.credentials, ctx)
	})
	return credential, nil
}

func managedHTTPSWriterContext(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil || !reflect.ValueOf(ctx).Comparable() {
		return false
	}
	_, bounded := ctx.Deadline()
	return bounded
}

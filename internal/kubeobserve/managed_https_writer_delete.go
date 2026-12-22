// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Delete retires the recorded route resources in reverse dependency order.
// checkRetirement verifies the current assignment's removal authority and, for
// the final ingress policy, that workload retirement or the site's default
// deny protects the backend. Revocation of the per-route OpenBao role and
// collection of the generated TLS Secret and Envoy Service belong to their
// owning controllers.
func (w *ManagedHTTPSWriter) Delete(ctx context.Context, plan *ManagedHTTPSRoute, version ManagedHTTPSRevision,
	checkRetirement func(context.Context) error,
) error {
	if !w.valid(plan, version, checkRetirement) {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, w.reader.timeout)
	defer cancel()
	release, err := w.config.Receipts.lock(plan.name)
	if err != nil {
		return err
	}
	defer release()
	receipt, err := w.config.Receipts.load(plan.name)
	if err != nil {
		return err
	}
	if err := checkRetirement(ctx); err != nil {
		return err
	}
	if receipt == nil {
		return nil // This journal has never authorized a route with this name.
	}
	binding, _, err := w.reader.receiptDigests(plan)
	if err != nil {
		return err
	}
	if !receipt.matchesRoute(plan.target.Address, binding) || (receipt.Version != version && !version.advances(receipt.Version)) {
		return fmt.Errorf("%w: stale retirement or route lifetime", ErrManagedHTTPSMismatch)
	}
	if receipt.Retired {
		return nil
	}
	token, err := readCredential(ctx, w.reader.credentials)
	if err != nil {
		return err
	}
	checkCurrent := func(ctx context.Context) error {
		d := plan.target.Deployment
		ns := managedHTTPSIdentity{routeReferenceResource{"", "v1", "Namespace", "namespaces", "", d.Namespace}, d.NamespaceUID}
		if _, err := w.reader.read(ctx, token, ns); err != nil {
			return err
		}
		return checkRetirement(ctx)
	}
	receipt.Schema, receipt.Address = 2, plan.target.Address
	receipt.Version, receipt.Retiring = version, true
	if err := w.config.Receipts.save(plan.name, receipt); err != nil {
		return err
	}
	state := managedHTTPSWrite{writer: w, plan: plan, receipt: receipt, token: token, checkCurrent: checkCurrent}
	for i := len(plan.objects) - 1; i >= 0; i-- {
		if err := state.delete(ctx, plan.objects[i].resource); err != nil {
			return err
		}
	}
	receipt.Retired = true
	return w.config.Receipts.save(plan.name, receipt)
}

func (s managedHTTPSWrite) delete(ctx context.Context, ref routeReferenceResource) error {
	claim, exists := s.receipt.Resources[ref.kind]
	if !exists {
		return nil
	}
	var err error
	if claim.UID == "" {
		claim, err = s.recoverCreate(ctx, ref, claim)
		if err != nil {
			return err
		}
	}
	live, err := s.readOwned(ctx, ref, claim.UID)
	if errors.Is(err, errManagedHTTPSMissing) {
		return s.forgetUnsent(ref.kind)
	}
	if err != nil {
		return err
	}
	// An update during the preceding revision can have committed immediately
	// before the fence changed. Both states retain the same verified UID.
	if _, err := s.confirmPending(ref, claim, live); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background",
		"preconditions": map[string]any{"uid": claim.UID, "resourceVersion": live.stamp.revision},
	})
	if err != nil {
		return ErrInvalidConfig
	}
	if err := s.checkCurrent(ctx); err != nil {
		return err
	}
	if _, err := s.mutate(ctx, http.MethodDelete, ref.path(), "application/json", body, nil, http.StatusOK, http.StatusAccepted); err != nil {
		return err
	}
	if _, err := s.readOwned(ctx, ref, claim.UID); errors.Is(err, errManagedHTTPSMissing) {
		return s.forgetUnsent(ref.kind)
	} else if err != nil {
		return err
	}
	return fmt.Errorf("%w: waiting for %s deletion", ErrManagedHTTPSPending, ref.kind)
}

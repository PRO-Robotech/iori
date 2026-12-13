//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentControllerReconcilesAnOpenRevisionAfterRestart(t *testing.T) {
	f := newFixture(t)
	f.live.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	effectCalls := 0
	attach := func() {
		t.Helper()
		f.controller.enrollments[0].ActiveRevision = func(_ context.Context, target *ioriv1.ControllerTarget, enrolled Enrollment) error {
			effectCalls++
			if enrolled.Address != f.enrollment.Address || target.GetTarget().GetMode() != activeMode ||
				target.GetCurrent().GetRevision() != f.live.GetCurrent().GetRevision() {
				t.Fatal("effect got a different enrollment or revision")
			}
			for _, owner := range f.owners {
				if !owner.open {
					t.Fatal("attempted effect before confirming all owner gates")
				}
			}
			saved, err := f.journal.load(enrolled)
			if err != nil || saved == nil || !saved.Done {
				t.Fatalf("attempted effect without a durable open activation: %v", err)
			}
			target.Current.Spec.SchemaVersion = "changed inside reconciler"
			// A lost effect reply must not cause the next pass to reopen or
			// re-report the activation. The effects have their own replay key.
			if effectCalls == 1 {
				return errTransportLost
			}
			return nil
		}
	}
	attach()
	f.poll(errTransportLost)
	if effectCalls != 1 || f.live.Current.Spec.SchemaVersion != "1" {
		t.Fatal("effect mutated the input snapshot or did not run")
	}

	f.restart()
	attach()
	f.controller.Poll(t.Context(), func(event Event) {
		t.Fatalf("retry emitted an unexpected activation or error: %+v", event)
	})
	if effectCalls != 2 || len(f.reports) != 1 || f.owners[0].openWrites != 1 {
		t.Fatal("the reopened controller did not retry only the effect")
	}
}

func TestAssignmentControllerChecksOwnerGatesBeforeEveryEffect(t *testing.T) {
	f := newFixture(t)
	f.live.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	f.poll(nil)
	effectCalls := 0
	f.controller.enrollments[0].ActiveRevision = func(_ context.Context, _ *ioriv1.ControllerTarget, _ Enrollment) error {
		effectCalls++
		return nil
	}

	f.owners[0].open = false
	f.pollGateConflict("test-jobs read_open: HTTP 409")
	if effectCalls != 0 || f.owners[0].openWrites != 1 {
		t.Fatal("read-back failure reached effect application or reopened an owner")
	}
}

func TestAssignmentControllerSettlesPendingOrdinaryEffectBeforeRecheckingGates(t *testing.T) {
	f := newFixture(t)
	ordinary := newOrdinaryWorkloadFixture(t)
	f.live.Current.Spec = ordinary.target.Current.Spec
	f.live.Current.SpecDigest = ordinary.target.Current.SpecDigest
	f.live.Current.NormalizationVersion = ordinary.target.Current.NormalizationVersion
	f.live.Current.ComponentFingerprints = ordinary.target.Current.ComponentFingerprints
	workloads, route := f.owners[2], f.owners[1]
	owner := &f.enrollment.Owners[2]
	owner.OrdinaryWorkloadComponentID = "worker"
	effects := &ordinaryOwnerTransport{scope: owner.Scope, digest: testWorkloadDigest("b"),
		commands: make(map[string]string), loseResponse: errTransportLost}
	pending, blockedMeasurements := false, 0
	owner.Transport = ordinaryOwnerTransportFunc(func(ctx context.Context, raw []byte) ([]byte, int, error) {
		payload, err := ownercontrol.Unwrap(raw, owner.Scope)
		if err != nil {
			return nil, 0, err
		}
		var req ownerRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return nil, 0, err
		}
		switch req.Action {
		case "execute":
			response, status, err := effects.PostStatus(ctx, raw)
			if errors.Is(err, errTransportLost) {
				pending = true
			}
			return response, status, err
		case "recover":
			response, status, err := effects.PostStatus(ctx, raw)
			if !pending || status != http.StatusOK || err != nil {
				t.Fatalf("exact read-only recovery did not settle the pending command: %d %v", status, err)
			}
			pending = false
			route.open = false
			return response, status, err
		case "preview":
			return effects.PostStatus(ctx, raw)
		case "measure":
			if pending {
				blockedMeasurements++
				return nil, http.StatusServiceUnavailable, nil
			}
		}
		return workloads.PostStatus(ctx, raw)
	})
	f.enrollment.ActiveRevision = func(ctx context.Context, target *ioriv1.ControllerTarget, enrolled Enrollment) error {
		return f.journal.ReconcileOrdinaryWorkloads(ctx, target, enrolled)
	}
	f.enrollment.RecoverWorkloads = func(ctx context.Context, target *ioriv1.ControllerTarget, enrolled Enrollment) (bool, error) {
		return f.journal.RecoverOrdinaryWorkloads(ctx, target, enrolled)
	}
	f.restart()
	f.poll(errTransportLost)
	if !pending || effects.dispatches != 1 || len(effects.requests) != 2 {
		t.Fatalf("fixture did not leave an applied workload with an unknown outcome: %+v", effects.requests)
	}
	execute := effects.requests[1]

	f.restart()
	f.pollGateConflict("test-routes read-open: HTTP 409")
	recoverRequest := execute
	recoverRequest.Action = "recover"
	if pending || blockedMeasurements != 1 || len(effects.requests) != 3 ||
		!reflect.DeepEqual(effects.requests[2], recoverRequest) || effects.dispatches != 1 {
		t.Fatalf("recovery did not settle the exact request without applying again: %+v", effects.requests)
	}
	route.open = true
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected event after full recheck: %+v", event) })
	if len(effects.requests) != 4 || !reflect.DeepEqual(effects.requests[3], execute) ||
		effects.dispatches != 1 || len(f.reports) != 1 || workloads.openWrites != 1 {
		t.Fatalf("recovery dispatched a new effect or reopened completed gates: %+v", effects.requests)
	}
}

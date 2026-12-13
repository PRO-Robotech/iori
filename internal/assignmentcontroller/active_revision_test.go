//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"testing"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentControllerReconcilesAnOpenRevisionAfterRestart(t *testing.T) {
	f := newFixture(t)
	f.live.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1"}
	effectCalls := 0
	attach := func() {
		t.Helper()
		configured, err := f.controller.WithActiveRevisionReconciler(func(_ context.Context, target *ioriv1.ControllerTarget, enrolled Enrollment) error {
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
		})
		if err != nil {
			t.Fatal(err)
		}
		f.controller = configured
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
	configured, err := f.controller.WithActiveRevisionReconciler(func(_ context.Context, _ *ioriv1.ControllerTarget, _ Enrollment) error {
		effectCalls++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.controller = configured

	f.owners[0].open = false
	f.poll(errOwnerResponse)
	if effectCalls != 0 || f.owners[0].openWrites != 1 {
		t.Fatal("read-back failure reached effect application or reopened an owner")
	}
}

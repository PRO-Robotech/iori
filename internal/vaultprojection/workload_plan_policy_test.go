// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

func TestManagedPlanPolicyPrefetchPreservesAuthorizationAndWALBracket(t *testing.T) {
	opening := []string{"inventory", "derived authorization", "candidate authorization"}
	prefetched := slices.Concat(opening, []string{"native ACL", "journal"})
	fallback := slices.Concat(opening, []string{"journal", "native ACL", "journal"})
	for _, tc := range []struct {
		name                                  string
		passiveReady, passiveWaitsForFallback bool
		rejectInventory, denyCandidate        bool
		cancelRequest, advanceHead            bool
		pendingHead, disabledHead             bool
		passiveErr, wantErr                   error
		wantSteps                             []string
	}{
		{name: "confirmed passive head", passiveReady: true, wantSteps: prefetched},
		{name: "passive read waits for local flush", passiveWaitsForFallback: true, wantSteps: fallback},
		{name: "passive read fails", passiveReady: true, passiveErr: ErrProjectionUnavailable, wantSteps: fallback},
		{name: "inventory unavailable", rejectInventory: true, wantErr: ErrProjectionUnavailable, wantSteps: opening[:1]},
		{name: "exact candidate denied", passiveReady: true, denyCandidate: true, wantErr: ErrProjectionNotReady, wantSteps: opening},
		{name: "caller cancels", cancelRequest: true, wantErr: ErrProjectionUnavailable, wantSteps: opening},
		{name: "head advances before exact candidate authorization", passiveReady: true, advanceHead: true,
			wantErr: ErrProjectionUnavailable, wantSteps: prefetched},
		{name: "closing head pending", passiveReady: true, pendingHead: true, wantErr: ErrProjectionNotReady, wantSteps: prefetched},
		{name: "closing head disabled", passiveReady: true, disabledHead: true, wantErr: ErrProjectionNotReady, wantSteps: prefetched},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, fixtureSlot, _ := managedDeploymentACLFixture(t)
				slot := managedPolicyTestSlot(t, f, fixtureSlot)
				inventory, err := NewWorkloadInventory(nil, slot)
				if err != nil {
					t.Fatal(err)
				}
				f.native.versioned = true
				native := &workloadPolicyFixture{reconcileTestVault: f.native, name: workloadPolicyName(slot.pin.ClientID)}
				writer, err := NewReconciler(slot.config, f.journal, native, inventory)
				if err != nil {
					t.Fatal(err)
				}
				plan := managedPolicyTestPlan(t, f, slot)
				initial, err := writer.Reconcile(t.Context(), slot.key)
				if err != nil {
					t.Fatal(err)
				}

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
				ordinaryStarted := make(chan struct{})
				var steps []string
				ordinaryReads := 0
				writer.reader.journal = scopedProjectionOpeningJournal{
					AppliedJournal: f.journal,
					onRead: func() {
						steps = append(steps, "journal")
						if ordinaryReads == 0 {
							close(ordinaryStarted)
						}
						ordinaryReads++
					},
					prefetch: func(readCtx context.Context, key ProjectionKey) (Revision, error) {
						defer close(finished)
						if key != slot.key {
							t.Errorf("passive head key = %v, want %v", key, slot.key)
						}
						close(started)
						select {
						case <-release:
							return initial, tc.passiveErr
						case <-readCtx.Done():
							if tc.passiveWaitsForFallback {
								select {
								case <-ordinaryStarted:
								case <-ctx.Done():
								}
							}
							return Revision{}, readCtx.Err()
						}
					},
				}
				f.native.afterRead = func() {
					steps = append(steps, "native ACL")
					f.journal.pending = tc.pendingHead
					f.journal.disabled = tc.disabledHead
				}
				bindings := slot.bindings
				calls := 0
				slot.bindings = openingBindingAuthorityFunc(func(ctx context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
					calls++
					if calls == 1 {
						steps = append(steps, "derived authorization")
						return bindings.AuthorizeRuntimeBindings(ctx, request)
					}
					steps = append(steps, "candidate authorization")
					if tc.cancelRequest {
						cancel()
					}
					if tc.denyCandidate {
						return false, nil
					}
					return bindings.AuthorizeRuntimeBindings(ctx, request)
				})
				current := func(ctx context.Context, key ProjectionKey, source DesiredSource) (Desired, error) {
					steps = append(steps, "inventory")
					select {
					case <-started:
					case <-ctx.Done():
						t.Error("passive head did not overlap the inventory read")
						return Desired{}, ctx.Err()
					}
					if tc.rejectInventory {
						return Desired{}, ErrProjectionUnavailable
					}
					if tc.passiveReady {
						close(release)
						synctest.Wait()
					}
					if tc.advanceHead {
						f.journal.revision.Number++
					}
					return source.ReadDesired(ctx, key)
				}
				got, err := inventory.ReadManagedPlanPolicy(ctx, writer.reader, current, &plan)
				if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && (!got.valid() || got.Applied != initial)) ||
					(tc.wantErr != nil && got != (WorkloadPlanPolicyEvidence{})) {
					t.Fatalf("managed policy proof = %+v, %v, want error %v", got, err, tc.wantErr)
				}
				select {
				case <-finished:
				default:
					t.Fatal("policy proof returned before its passive read completed")
				}
				if !slices.Equal(steps, tc.wantSteps) {
					t.Fatalf("read order = %v, want %v", steps, tc.wantSteps)
				}
			})
		})
	}
}

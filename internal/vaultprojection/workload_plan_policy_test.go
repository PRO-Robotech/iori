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
		stalePassiveHead, currentHeadStale    bool
		rejectInventory, denyCandidate        bool
		cancelRequest, advanceHead            bool
		openingPending, driftNative           bool
		pendingHead, disabledHead             bool
		passiveErr, candidateErr, wantErr     error
		wantSteps                             []string
	}{
		{name: "confirmed passive head", passiveReady: true, wantSteps: prefetched},
		{name: "passive read waits for local flush", passiveWaitsForFallback: true, wantSteps: fallback},
		{name: "passive read fails", passiveReady: true, passiveErr: ErrProjectionUnavailable, wantSteps: fallback},
		{name: "stale passive digest is replaced before native verification", stalePassiveHead: true, wantSteps: fallback},
		{name: "current digest remains stale after the authorized read", stalePassiveHead: true, currentHeadStale: true,
			wantErr: ErrProjectionNotReady, wantSteps: fallback[:len(fallback)-1]},
		{name: "fallback digest is stale", currentHeadStale: true,
			wantErr: ErrProjectionNotReady, wantSteps: fallback[:len(fallback)-1]},
		{name: "stale passive digest with pending current head", stalePassiveHead: true, openingPending: true,
			wantErr: ErrProjectionNotReady, wantSteps: fallback[:len(opening)+1]},
		{name: "native ACL drifts after the stale digest is replaced", stalePassiveHead: true, driftNative: true,
			wantErr: ErrProjectionNotReady, wantSteps: fallback[:len(fallback)-1]},
		{name: "closing head changes after the stale digest is replaced", stalePassiveHead: true, pendingHead: true,
			wantErr: ErrProjectionNotReady, wantSteps: fallback},
		{name: "inventory unavailable", rejectInventory: true, wantErr: ErrProjectionUnavailable, wantSteps: opening[:1]},
		{name: "exact candidate denied", stalePassiveHead: true, denyCandidate: true, wantErr: ErrProjectionNotReady, wantSteps: opening},
		{name: "candidate authorization fails", stalePassiveHead: true, candidateErr: ErrProjectionUnavailable,
			wantErr: ErrProjectionUnavailable, wantSteps: opening},
		{name: "caller cancels", cancelRequest: true, wantErr: ErrProjectionUnavailable, wantSteps: opening},
		{name: "caller cancels with a stale passive digest", stalePassiveHead: true, cancelRequest: true,
			wantErr: ErrProjectionUnavailable, wantSteps: opening},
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
				passiveHead, wantApplied := initial, initial
				staleDigest := journalTestDigest("a")
				if tc.stalePassiveHead {
					passiveHead.Digest = staleDigest
					wantApplied.Number++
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
							return passiveHead, tc.passiveErr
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
					if tc.driftNative {
						f.native.policy = "invalid native policy"
					}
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
					if tc.denyCandidate || tc.candidateErr != nil {
						return false, tc.candidateErr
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
					if tc.passiveReady || tc.stalePassiveHead {
						close(release)
						synctest.Wait()
					}
					if tc.advanceHead || tc.stalePassiveHead {
						f.journal.revision.Number++
					}
					if tc.currentHeadStale {
						f.journal.revision.Digest = staleDigest
					}
					f.journal.pending = tc.openingPending
					return source.ReadDesired(ctx, key)
				}
				got, err := inventory.ReadManagedPlanPolicy(ctx, writer.reader, current, &plan)
				if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && (!got.valid() || got.Applied != wantApplied)) ||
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

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type bindingRecoveryFixture struct {
	t       *testing.T
	record  dborderowner.EffectRecord
	frozen  dborderowner.FrozenEffectPlan
	findErr error
	resolve func(dborderowner.EffectOutcome, []byte) (dborderowner.EffectResolution, error)
}

func (f *bindingRecoveryFixture) Find(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error) {
	return f.record, f.findErr
}

func (f *bindingRecoveryFixture) FindFrozenPlan(context.Context, dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
	if f.findErr == nil {
		f.t.Fatal("permit recovery attempted to start a new native write")
	}
	return f.frozen, nil
}

func (f *bindingRecoveryFixture) Resolve(_ context.Context, outcome dborderowner.EffectOutcome, proof []byte) (dborderowner.EffectResolution, error) {
	if f.resolve == nil {
		f.t.Fatal("recovery attempted an unauthorized resolution")
	}
	return f.resolve(outcome, proof)
}

func TestOpenBaoBindingReconcilerRecoversBeforeItCanWriteAgain(t *testing.T) {
	for _, tc := range []struct {
		name            string
		alreadyResolved bool
		incompleteAudit bool
		uncertainWAL    bool
	}{
		{name: "recover native success after losing the write response"},
		{name: "original resolution replay", alreadyResolved: true},
		{name: "wait for complete audit", incompleteAudit: true},
		{name: "do not publish after uncertain resolution WAL", uncertainWAL: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			observer, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := observer.ObserveApplied(t.Context(), f.order)
			if err != nil {
				t.Fatal(err)
			}
			if tc.alreadyResolved {
				f.record.Resolution = &dborderowner.EffectResolution{Outcome: got.Outcome}
			}
			f.complete = !tc.incompleteAudit
			journal := &bindingRecoveryFixture{t: t, record: f.record}
			resolutions, signatures := 0, 0
			var resolveErr error
			if tc.uncertainWAL {
				resolveErr = dborderowner.ErrUnavailable
			}
			journal.resolve = func(outcome dborderowner.EffectOutcome, proof []byte) (dborderowner.EffectResolution, error) {
				if outcome != got.Outcome || string(proof) != "signed native outcome" {
					t.Fatal("resolution changed the observed outcome or proof")
				}
				resolutions++
				return dborderowner.EffectResolution{Outcome: outcome}, resolveErr
			}
			reconciler := &OpenBaoBindingReconciler{broker: &OpenBaoBroker{config: OpenBaoBrokerConfig{
				Scope: f.cfg.Scope, Vault: f.target.Vault, VaultPathPrefix: f.cfg.VaultPathPrefix,
				FingerprintKeyID: f.cfg.FingerprintKeyID, Identity: f.cfg.Identity, ExpectedBinding: f.cfg.ExpectedBinding,
			}}, observer: observer, journal: journal, signOutcome: func(_ context.Context, observation OpenBaoBindingObservation) ([]byte, error) {
				if observation.Outcome != got.Outcome || observation.NativeRequestID != got.NativeRequestID || observation.Version != "1" {
					t.Fatal("signer did not receive the exact independently observed write")
				}
				signatures++
				return []byte("signed native outcome"), nil
			}}
			wrong := f.target
			wrong.Binding.SourceID += "-foreign"
			if rejected, err := reconciler.Reconcile(t.Context(), f.order, wrong); rejected != (OpenBaoBindingObservation{}) ||
				!errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("another binding target reached native recovery: %v", err)
			}
			result, err := reconciler.Reconcile(t.Context(), f.order, f.target)
			if tc.incompleteAudit || tc.uncertainWAL {
				if result != (OpenBaoBindingObservation{}) || !errors.Is(err, dborderowner.ErrUnavailable) {
					t.Fatalf("unconfirmed binding was released: %v", err)
				}
			} else if err != nil || result.Outcome != got.Outcome {
				t.Fatalf("independently observed binding not resolved: %v", err)
			}
			want := 1
			if tc.alreadyResolved || tc.incompleteAudit {
				want = 0
			}
			if resolutions != want || signatures != want {
				t.Fatalf("resolver and signer called %d/%d times, want %d", resolutions, signatures, want)
			}
		})
	}
}

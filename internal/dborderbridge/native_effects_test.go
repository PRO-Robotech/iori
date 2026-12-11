// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestNativePublicationRequiresResolvedExactBinding(t *testing.T) {
	for _, tc := range []struct {
		name              string
		change            func(*dbordereffect.OpenBaoBindingObservation)
		readErr           error
		journalErr        error
		foreignResolution bool
		expected          error
	}{
		{name: "sign independently verified exact version"},
		{name: "never sign uncertain write", readErr: dbordereffect.ErrUnresolvedOpenBaoBinding, expected: dborderowner.ErrUnavailable},
		{name: "refuse foreign version", change: func(o *dbordereffect.OpenBaoBindingObservation) { o.Version = "2" }, expected: dborderowner.ErrDenied},
		{name: "refuse foreign request", change: func(o *dbordereffect.OpenBaoBindingObservation) {
			o.Outcome.Intent.Order.Key.RequestID = "foreign"
		}, expected: dborderowner.ErrDenied},
		{name: "require the complete durable applied set", journalErr: dborderowner.ErrNotFound, expected: dborderowner.ErrNotFound},
		{name: "refuse a different native outcome from the journal", foreignResolution: true, expected: dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coord, f := newBridgeFixture(t)
			f.pending = "resources"
			f.reconcile(t, coord, nil)
			request := BindingRequest{Accepted: f.order.Accepted, Resources: f.resources, Vault: coord.config.Vault, Binding: f.binding}
			order := dborderowner.EffectOrder{Key: request.Accepted.Key, AttemptID: request.Accepted.AttemptID, DecisionID: request.Accepted.DecisionID}
			target := dbordereffect.OpenBaoBindingTarget{Vault: request.Vault, Binding: request.Binding}
			observation := dbordereffect.OpenBaoBindingObservation{Version: "1", Outcome: dborderowner.EffectOutcome{
				Intent: dborderowner.EffectIntent{Order: order, Operation: dborderowner.CreateBinding}, Disposition: dborderowner.EffectApplied,
			}}
			if tc.change != nil {
				tc.change(&observation)
			}
			signed := false
			want := dborderowner.PublicationAttestation{
				ResourceAttestation: dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID, Resources: f.resources},
				Binding:             f.binding, Vault: request.Vault,
			}
			effects := [5]dborderowner.AppliedEffect{}
			for i, operation := range [...]dborderowner.EffectOperation{
				dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole,
			} {
				effects[i].Dispatch.Permit.Intent = dborderowner.EffectIntent{Order: order, Operation: operation}
			}
			effects[4].Resolution.Outcome = observation.Outcome
			if tc.foreignResolution {
				effects[4].Resolution.Outcome.NativeDigest = "different"
			}
			authority := &nativeEffectAuthority{
				binding: func(_ context.Context, gotOrder dborderowner.EffectOrder, gotTarget dbordereffect.OpenBaoBindingTarget) (dbordereffect.OpenBaoBindingObservation, error) {
					if gotOrder != order || gotTarget != target {
						t.Fatal("recovery received a different order or physical destination")
					}
					return observation, tc.readErr
				},
				read: func(_ context.Context, got dborderowner.EffectOrder, includeBinding bool) ([5]dborderowner.AppliedEffect, error) {
					if got != order || !includeBinding {
						t.Fatal("publication did not request the full exact journal snapshot")
					}
					return effects, tc.journalErr
				},
				sign: func(_ context.Context, got dborderowner.NativeEffectAttestation) ([]byte, error) {
					signed = true
					if got.Publication != want || got.Resources != want.ResourceAttestation || got.Effects != effects {
						t.Fatal("publication signer received different pinned resources or applied receipts")
					}
					return []byte("exact signed publication"), nil
				},
			}
			report, err := authority.ReconcileBinding(t.Context(), request)
			if !errors.Is(err, tc.expected) {
				t.Fatalf("publication reconciliation error: %v, want %v", err, tc.expected)
			}
			if tc.expected != nil {
				if signed || report != nil {
					t.Fatal("unexpected publication from an unproven effect")
				}
				return
			}
			if !signed || report == nil || report.Attestation != want || string(report.Proof) != "exact signed publication" {
				t.Fatal("missing verified publication report")
			}
		})
	}
}

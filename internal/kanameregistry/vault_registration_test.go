// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameregistry

import (
	"context"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeVaultRegistrationChecksTheExactCreatorParentAndVersion(t *testing.T) {
	const nativeVersion = "2026-12-04T13:12:12.000123Z"
	for _, sample := range []struct{ kind, id string }{{"config", configID}, {"secret", secretID}} {
		t.Run(sample.kind, func(t *testing.T) {
			input := service.RegistrationQuery{
				Object: "iori_" + sample.kind + ":" + sample.id, Address: scope,
				Ancestors: vaultAncestors(), SourceVersion: nativeVersion, ExpectedNativeCreator: "user:usr-creator",
				ModelRevision: pin.Revision, ModelDigest: pin.Digest, TraceID: "native-confirmation",
			}
			for _, edit := range []struct {
				name string
				do   func(*Snapshot)
			}{
				{name: "exact"},
				{name: "other version", do: func(f *Snapshot) { f.SourceVersion = version }},
				{name: "other parent", do: func(f *Snapshot) { f.Ancestors[0] = "iori_environment:ien-00000000000000000" }},
				{name: "other creator", do: func(f *Snapshot) { f.NativeCreatorMatched = false }},
			} {
				t.Run(edit.name, func(t *testing.T) {
					a := adapterFor(t, func(_ context.Context, q Query) (Result, error) {
						if q.Object != input.Object || q.AccountID != scope.AccountID || q.ProjectID != scope.ProjectID ||
							q.SourceVersion != nativeVersion || q.ExpectedNativeCreator != input.ExpectedNativeCreator ||
							!slices.Equal(q.Ancestors, input.Ancestors) {
							t.Fatal("native registration query did not bind the exact item")
						}
						fact := observation(q)
						fact.Ancestors = slices.Clone(fact.Ancestors)
						fact.NativeCreatorMatched = true
						if edit.do != nil {
							edit.do(fact)
						}
						return Result{Outcome: Confirmed, Snapshot: fact}, nil
					}, func(_ context.Context, rpc, id string) (store.Registration, error) {
						if rpc != store.ConfirmEnvironmentRPC || id != environmentID {
							t.Fatal("wrong locally confirmed parent")
						}
						return reserved(scope), nil
					})
					fact, err := a.CheckRegistration(t.Context(), input)
					if edit.do == nil {
						if err != nil || fact.Outcome != service.RegistrationConfirmed || !fact.NativeCreatorMatched ||
							fact.SourceVersion != nativeVersion {
							t.Fatalf("exact native proof did not confirm: %+v, %v", fact, err)
						}
					} else if err == nil || fact.Outcome == service.RegistrationConfirmed {
						t.Fatal("accepted a split native registration proof")
					}
				})
			}
		})
	}
}

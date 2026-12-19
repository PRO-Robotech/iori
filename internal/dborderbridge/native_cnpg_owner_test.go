// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
)

func TestNativeCNPGProofVerifierRequiresIndependentResourceChecks(t *testing.T) {
	plan, _, _ := nativePlanFixtureConfig(t)
	cfg := NativeCNPGOwnerConfig{
		Registry: plan.Registry, OpenBaoPlan: plan.OpenBao, MaxPermit: time.Second, ControllerID: "installed-controller",
		CNPG: NativeCNPGAuthorities{Writer: dbordereffect.CNPGCreateClientConfig{Writer: plan.CNPG.Profile.Writer}},
		Proof: NativeProofAuthorities{Audience: "database-orders", Keys: make(map[dborderproof.Role]dborderproof.VerificationKey),
			Checks: dborderproof.Checks{
				Admission: denyCNPGProof[dborderowner.Admission], Permit: denyCNPGProof[dborderowner.EffectPermit],
				Outcome: denyCNPGProof[dborderowner.EffectOutcome], Close: denyCNPGProof[dborderowner.EffectOrder],
				Resources: denyCNPGProof[dborderowner.ResourceAttestation], Correlation: denyCNPGProof[dborderowner.NativeEffectAttestation],
			}},
	}
	for index, role := range [...]dborderproof.Role{
		dborderproof.AdmissionRole, dborderproof.PermitRole, dborderproof.OutcomeRole,
		dborderproof.CloseRole, dborderproof.ResourcesRole,
	} {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Proof.Keys[role] = dborderproof.VerificationKey{Issuer: "authority", KeyID: fmt.Sprintf("key-%d", index), PublicKey: public}
	}
	if _, err := cfg.proofVerifier(false); err != nil {
		t.Fatalf("CNPG proof enrollment failed: %v", err)
	}
	if _, err := cfg.proofVerifier(true); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("full proof enrollment allowed a missing publication role: %v", err)
	}
	cfg.Proof.Checks.Correlation = nil
	if _, err := cfg.proofVerifier(false); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("CNPG proof enrollment allowed missing resource correlation: %v", err)
	}
}

func denyCNPGProof[T any](context.Context, T) (bool, time.Time, error) {
	return false, time.Time{}, nil
}

func TestNativeCNPGOwnerPinsOnceThenFullOwnerPublishes(t *testing.T) {
	bridge, f := newBridgeFixture(t)
	owner := cnpgOwnerFixture(bridge, f)
	accepted := f.admitOrder(t, bridge, nil)
	f.assertCalls(t, "target", "find", "admit", "target", "accept")

	f.pending = "resources"
	if resources, err := owner.ReconcileResources(t.Context(), accepted); err != nil || resources != nil {
		t.Fatalf("pending CNPG reconciliation returned %+v, %v", resources, err)
	}
	f.assertCalls(t, "target", "find", "expected", "resources")

	f.pending = ""
	f.loseWrite = "pin"
	if resources, err := owner.ReconcileResources(t.Context(), accepted); !errors.Is(err, dborderowner.ErrUnavailable) || resources != nil {
		t.Fatalf("lost WAL confirmation returned %+v, %v", resources, err)
	}
	f.assertCalls(t, "target", "find", "expected", "resources", "pin")

	f.loseWrite = ""
	f.target.Target.Generation++
	if resources, err := owner.ReconcileResources(t.Context(), accepted); err != nil || resources == nil || *resources != f.resources {
		t.Fatalf("confirmed pin recovery returned %+v, %v", resources, err)
	}
	f.assertCalls(t, "target", "find", "expected")
	if f.order.Publication != nil || f.physicalCreates != 1 || f.physicalPublications != 0 {
		t.Fatalf("CNPG recovery changed resources or published a binding: %+v", f.order)
	}

	published := f.reconcile(t, bridge, nil)
	if published.Stage != PublishedStage || published.Publication == nil || published.Publication.Resources != f.resources ||
		published.Publication.Binding != f.binding || published.Publication.AttemptID != accepted.AttemptID {
		t.Fatalf("full owner did not publish the original pin: %+v", published)
	}
	f.assertCalls(t, "target", "find", "expected", "binding", "publish")

	if resources, err := owner.ReconcileResources(t.Context(), accepted); err != nil || resources == nil || *resources != f.resources {
		t.Fatalf("historical pin recovery returned %+v, %v", resources, err)
	}
	f.assertCalls(t, "target", "find", "expected")
}

func TestNativeCNPGOwnerRejectsUnconfirmedOrForeignState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*bridgeFixture, *dborderowner.AcceptedOrder)
		want  error
		calls []string
	}{
		{"foreign tenant", func(_ *bridgeFixture, order *dborderowner.AcceptedOrder) {
			order.Key.Scope.Address.AccountID = "foreign"
		}, dborderowner.ErrDenied, nil},
		{"revoked target", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.targetErr = status.Error(codes.PermissionDenied, "private")
		}, dborderowner.ErrDenied, []string{"target"}},
		{"pending assignment", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.target.Target.Mode = "pending_barrier"
		}, dborderowner.ErrDenied, []string{"target"}},
		{"different controller", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.controller = "foreign-controller"
		}, dborderowner.ErrDenied, nil},
		{"unconfirmed acceptance", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.findErr = dborderowner.ErrUnavailable
		}, dborderowner.ErrUnavailable, []string{"target", "find"}},
		{"different admitted decision", func(_ *bridgeFixture, order *dborderowner.AcceptedOrder) {
			order.DecisionID = order.AttemptID
		}, dborderowner.ErrConflict, []string{"target", "find"}},
		{"different admission proof", func(_ *bridgeFixture, order *dborderowner.AcceptedOrder) {
			order.EvidenceDigest = ""
		}, dborderowner.ErrConflict, []string{"target", "find"}},
		{"superseded target view", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.target.Target.Generation--
		}, dborderowner.ErrConflict, []string{"target", "find"}},
		{"foreign binding coordinates", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.binding.Reference.Path = "foreign/data/db-primary"
		}, dborderowner.ErrConflict, []string{"target", "find", "expected"}},
		{"resource UID aliases namespace", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.alterResource = func(report *ResourceReport) {
				report.Attestation.Resources.DatabaseUID = f.resources.NamespaceUID
			}
		}, dborderowner.ErrDenied, []string{"target", "find", "expected", "resources"}},
		{"unconfirmed physical outcome", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.loseEffect = "resources"
		}, dborderowner.ErrUnavailable, []string{"target", "find", "expected", "resources"}},
		{"stored resources without evidence", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.order.Resources = &f.resources
		}, dborderowner.ErrConflict, []string{"target", "find", "expected"}},
		{"publication without resources", func(f *bridgeFixture, _ *dborderowner.AcceptedOrder) {
			f.order.Publication = &dborderowner.Publication{}
		}, dborderowner.ErrConflict, []string{"target", "find", "expected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, f := newBridgeFixture(t)
			owner := cnpgOwnerFixture(bridge, f)
			accepted := f.admitOrder(t, bridge, nil)
			f.assertCalls(t, "target", "find", "admit", "target", "accept")
			tc.alter(f, &accepted)
			resources, err := owner.ReconcileResources(t.Context(), accepted)
			if !errors.Is(err, tc.want) || resources != nil {
				t.Fatalf("reconciliation returned %+v, %v, want %v", resources, err, tc.want)
			}
			f.assertCalls(t, tc.calls...)
		})
	}
}

func TestNativeCNPGOwnerRefusesCanceledContext(t *testing.T) {
	bridge, f := newBridgeFixture(t)
	owner := cnpgOwnerFixture(bridge, f)
	accepted := f.admitOrder(t, bridge, nil)
	f.assertCalls(t, "target", "find", "admit", "target", "accept")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resources, err := owner.ReconcileResources(ctx, accepted)
	if !errors.Is(err, dborderowner.ErrUnavailable) || resources != nil {
		t.Fatalf("canceled reconciliation returned %+v, %v", resources, err)
	}
	f.assertCalls(t)
}

func cnpgOwnerFixture(bridge *Coordinator, fixture *bridgeFixture) *NativeCNPGOwner {
	cfg := bridge.config
	return &NativeCNPGOwner{target: bridge.target, stage: resourceStage{
		registry: fixture, reconcile: fixture.ReconcileResources,
		clusterID: cfg.ClusterID, namespaceUID: cfg.NamespaceUID, vault: cfg.Vault,
	}}
}

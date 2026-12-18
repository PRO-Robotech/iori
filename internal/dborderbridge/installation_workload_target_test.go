// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type installationTargetFixture struct {
	*bridgeFixture
	home      string
	afterRead func()
}

func (f *installationTargetFixture) BoundController() (string, string) { return f.controller, f.home }

func (f *installationTargetFixture) GetTarget(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if environment != f.scope.Address.EnvironmentID {
		return nil, status.Error(codes.NotFound, "out of scope")
	}
	target, err := f.bridgeFixture.GetTarget(ctx, environment)
	if f.afterRead != nil {
		f.afterRead()
	}
	return target, err
}

func newInstallationBridgeConfig(t *testing.T) (Config, *installationTargetFixture) {
	t.Helper()
	coordinator, base := newBridgeFixture(t)
	f := &installationTargetFixture{bridgeFixture: base, home: "installation-home"}
	f.target.Target.Generation = 1
	f.target.TrustedBuildState = &ioriv1.TrustedBuildState{
		Mode: "base", AssignmentGeneration: 1, RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false),
	}
	updateInstallationSpec(t, f.target, func(declared *ioriv1.ApplicationSpec) {
		declared.Components[0].ComponentId = "notes-web"
	})
	config := coordinator.config
	config.Targets = f
	config.ControllerHomeAccountID = f.home
	config.InstallationWorkload = InstallationWorkloadTarget{
		TargetID: "workload", ComponentID: "notes-web", RequiredPlatforms: []string{"linux/amd64"},
	}
	return config, f
}

func updateInstallationSpec(t *testing.T, target *ioriv1.ControllerTarget, edit func(*ioriv1.ApplicationSpec)) {
	t.Helper()
	current := target.Current
	edit(current.Spec)
	normalized, err := spec.NormalizeV1(current.Spec, current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	current.Spec, current.SpecDigest = normalized.Spec, normalized.Digest
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		current.ComponentFingerprints = append(current.ComponentFingerprints, &ioriv1.ComponentFingerprint{
			ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id],
		})
	}
}

func updateInstallationInventory(t *testing.T, target *ioriv1.ControllerTarget, inventory ...store.FenceTarget) {
	t.Helper()
	canonical, digest, ok := store.CanonicalFenceTargets(inventory)
	if !ok {
		t.Fatal("invalid test inventory")
	}
	target.ProtectedTargetsDigest = digest
	target.ProtectedTargets = make([]*ioriv1.FenceTarget, len(canonical))
	for i, row := range canonical {
		target.ProtectedTargets[i] = &ioriv1.FenceTarget{Kind: row.Kind, TargetId: row.TargetID}
	}
}

func TestInstallationAdmissionRequiresExplicitHomeAndWorkloadPins(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config, *installationTargetFixture)
		want error
	}{
		{"foreign transport without opt-in", func(cfg *Config, _ *installationTargetFixture) {
			cfg.ControllerHomeAccountID, cfg.InstallationWorkload = "", InstallationWorkloadTarget{}
		}, dborderowner.ErrDenied},
		{"home equals tenant", func(cfg *Config, f *installationTargetFixture) {
			cfg.ControllerHomeAccountID, f.home = f.scope.Address.AccountID, f.scope.Address.AccountID
		}, dborderowner.ErrInvalid},
		{"different credential home", func(_ *Config, f *installationTargetFixture) { f.home = "other-home" }, dborderowner.ErrDenied},
		{"different controller", func(_ *Config, f *installationTargetFixture) { f.controller = "other-controller" }, dborderowner.ErrDenied},
		{"missing workload target", func(cfg *Config, _ *installationTargetFixture) {
			cfg.InstallationWorkload.TargetID = ""
		}, dborderowner.ErrInvalid},
		{"invalid component ID", func(cfg *Config, _ *installationTargetFixture) {
			cfg.InstallationWorkload.ComponentID = "notes/Web"
		}, dborderowner.ErrInvalid},
		{"missing policy platforms", func(cfg *Config, _ *installationTargetFixture) {
			cfg.InstallationWorkload.RequiredPlatforms = nil
		}, dborderowner.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, f := newInstallationBridgeConfig(t)
			tc.edit(&config, f)
			if coordinator, err := NewAdmittedOrderCoordinator(config); !errors.Is(err, tc.want) || coordinator != nil {
				t.Fatalf("unexpected coordinator: %v, %v", coordinator, err)
			}
			f.assertCalls(t)
		})
	}
}

func TestNativeOwnerConfigRetainsTenantWithInstalledHome(t *testing.T) {
	config, f := newInstallationBridgeConfig(t)
	owner := NativeOwnerConfig{
		ControllerID: config.ControllerID, ControllerHomeAccountID: config.ControllerHomeAccountID,
		InstallationWorkload: config.InstallationWorkload, Targets: f,
		Registry: dborderowner.Config{Scope: config.Scope},
	}
	target, err := owner.coordinatorConfig().bindTarget()
	if err != nil {
		t.Fatal(err)
	}
	orders, err := target.discover(t.Context())
	if err != nil || len(orders) != 1 || orders[0].Key.Scope != config.Scope ||
		orders[0].ControllerSubjectID != "service_account:"+config.ControllerID {
		t.Fatalf("unexpected source orders: %+v, %v", orders, err)
	}
}

func TestInstallationOrderRefusesChangedTarget(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *ioriv1.ControllerTarget)
		want error
	}{
		{"new assignment", func(_ *testing.T, target *ioriv1.ControllerTarget) { target.Target.Generation++ }, dborderowner.ErrDenied},
		{"pending assignment", func(_ *testing.T, target *ioriv1.ControllerTarget) { target.Target.Mode = "pending_barrier" }, dborderowner.ErrDenied},
		{"outdated plan", func(_ *testing.T, target *ioriv1.ControllerTarget) { target.PlanState = "outdated" }, dborderowner.ErrDenied},
		{"missing saved revision", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Target.Revision, target.Current = nil, nil
		}, dborderowner.ErrDenied},
		{"home as target account", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Target.Address.AccountId = "installation-home"
		}, dborderowner.ErrUnavailable},
		{"neighboring project", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Target.Address.ProjectId = "other-project"
		}, dborderowner.ErrUnavailable},
		{"neighboring application", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Target.Address.ApplicationId = "iap-00000000000000002"
		}, dborderowner.ErrUnavailable},
		{"neighboring environment", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Target.Address.EnvironmentId = "ien-00000000000000002"
		}, dborderowner.ErrUnavailable},
		{"different workload owner", func(t *testing.T, target *ioriv1.ControllerTarget) {
			updateInstallationInventory(t, target, store.FenceTarget{Kind: "workloads", TargetID: "other-workload"})
		}, dborderowner.ErrDenied},
		{"additional owner", func(t *testing.T, target *ioriv1.ControllerTarget) {
			updateInstallationInventory(t, target, store.FenceTarget{Kind: "workloads", TargetID: "workload"},
				store.FenceTarget{Kind: "routes", TargetID: "route"})
		}, dborderowner.ErrDenied},
		{"route retirement", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.RouteRetirements = []*ioriv1.RouteRetirement{{RemovedAtRevision: 1}}
		}, dborderowner.ErrDenied},
		{"workload retirement", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{ComponentId: "removed", ComponentKind: "worker", RemovedAtRevision: 1}}
		}, dborderowner.ErrDenied},
		{"more retirements", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.MoreWorkloadRetirements = true
		}, dborderowner.ErrDenied},
		{"missing policy", func(_ *testing.T, target *ioriv1.ControllerTarget) { target.TrustedBuildState = nil }, dborderowner.ErrDenied},
		{"closed policy", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.TrustedBuildState.Mode = "closed"
		}, dborderowner.ErrDenied},
		{"changed base policy generation", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.TrustedBuildState.Generation++
		}, dborderowner.ErrDenied},
		{"changed platforms", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.TrustedBuildState.RequiredPlatforms = []string{"linux/arm64"}
		}, dborderowner.ErrDenied},
		{"policy transition", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.TrustedBuildState.TransitionOpen = proto.Bool(true)
		}, dborderowner.ErrDenied},
		{"active policy barrier", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.ActiveTrustedBuildBarrier = &ioriv1.TrustedBuildBarrierActivation{OperationId: "other"}
		}, dborderowner.ErrDenied},
		{"different enrolled component", func(t *testing.T, target *ioriv1.ControllerTarget) {
			updateInstallationSpec(t, target, func(declared *ioriv1.ApplicationSpec) { declared.Components[0].ComponentId = "other" })
		}, dborderowner.ErrDenied},
		{"additional component", func(t *testing.T, target *ioriv1.ControllerTarget) {
			updateInstallationSpec(t, target, func(declared *ioriv1.ApplicationSpec) {
				other := proto.CloneOf(declared.Components[0])
				other.ComponentId = "other"
				declared.Components = append(declared.Components, other)
			})
		}, dborderowner.ErrDenied},
		{"changed workload fingerprint", func(_ *testing.T, target *ioriv1.ControllerTarget) {
			target.Current.ComponentFingerprints[0].Fingerprint = bridgeDigest
		}, dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, f := newInstallationBridgeConfig(t)
			bridge, err := NewAdmittedOrderCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(t, f.target)
			f.reconcile(t, bridge, tc.want)
			f.assertCalls(t, "target")
		})
	}
}

func TestInstallationOrderRechecksCredentialBindingAndPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*installationTargetFixture)
	}{
		{"home", func(f *installationTargetFixture) { f.home = "other-home" }},
		{"actor", func(f *installationTargetFixture) { f.controller = "other-controller" }},
		{"policy", func(f *installationTargetFixture) { f.target.TrustedBuildState.Generation++ }},
	} {
		t.Run(tc.name+" after admission", func(t *testing.T) {
			config, f := newInstallationBridgeConfig(t)
			bridge, err := NewAdmittedOrderCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			f.alterAdmission = func(*dborderowner.Admission) { tc.edit(f) }
			f.admitOrder(t, bridge, dborderowner.ErrDenied)
			if f.order != (dborderowner.Order{}) || len(f.calls) < 3 || f.calls[len(f.calls)-1] == "accept" {
				t.Fatalf("changed binding reached registry: %v", f.calls)
			}
		})
	}
	t.Run("credential changes during target RPC", func(t *testing.T) {
		config, f := newInstallationBridgeConfig(t)
		bridge, err := NewAdmittedOrderCoordinator(config)
		if err != nil {
			t.Fatal(err)
		}
		f.afterRead = func() { f.home = "other-home" }
		f.reconcile(t, bridge, dborderowner.ErrDenied)
		f.assertCalls(t, "target")
	})
}

func TestInstallationOrderSignerReadsExactTenant(t *testing.T) {
	config, f := newInstallationBridgeConfig(t)
	bridge, err := NewAdmittedOrderCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	admission, independent := nativeAdmissionFixture(bridge, f.bridgeFixture)
	reader := &installationTargetFixture{bridgeFixture: independent, home: config.ControllerHomeAccountID}
	admission.Targets, admission.ControllerHomeAccountID = reader, config.ControllerHomeAccountID
	admission.InstallationWorkload = config.InstallationWorkload
	authority, err := NewNativeAdmissionAuthority(admission)
	if err != nil {
		t.Fatal(err)
	}
	bridge.config.Admission = authority
	accepted := f.admitOrder(t, bridge, nil)
	if accepted.Key.Scope != config.Scope || accepted.ControllerSubjectID != "service_account:"+config.ControllerID ||
		accepted.AssignmentGeneration != 1 {
		t.Fatalf("unexpected admitted order: %+v", accepted)
	}
	reader.assertCalls(t, "target")
	f.assertCalls(t, "target", "find", "target", "accept")

	foreign := sourceOrder(accepted.Admission)
	foreign.Key.Scope.Address.ProjectID = "other-project"
	if fact, proof, err := authority.Admit(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) ||
		fact != (dborderowner.Admission{}) || len(proof) != 0 {
		t.Fatalf("signer accepted a neighboring project: %+v, %v", fact, err)
	}
	reader.home = "new-home"
	if fact, proof, err := authority.Admit(t.Context(), sourceOrder(accepted.Admission)); !errors.Is(err, dborderowner.ErrDenied) ||
		fact != (dborderowner.Admission{}) || len(proof) != 0 {
		t.Fatalf("signer accepted a changed controller home: %+v, %v", fact, err)
	}
	reader.assertCalls(t)
}

func TestInstallationQualificationChecksIndependentTargetReads(t *testing.T) {
	config, f := newInstallationBridgeConfig(t)
	plan, _ := nativePlanFixture(t)
	profile := plan.CNPG.Profile
	coordinator, err := NewAdmittedOrderCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	accepted := f.admitOrder(t, coordinator, nil)
	order := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	changes := func() {}
	var ledgerReads int
	stateCfg := CNPGQualificationStateConfig{
		Namespace: profile.Namespace, ControllerID: config.ControllerID, ControllerHomeAccountID: config.ControllerHomeAccountID,
		InstallationWorkload: config.InstallationWorkload, Targets: f,
		ReadProfile: func(context.Context) (dbordereffect.CNPGOrderPlanProfile, error) {
			changes()
			return profile, nil
		},
	}
	target, err := stateCfg.bindTarget()
	if err != nil {
		t.Fatal(err)
	}
	reader := &CNPGQualificationStateReader{config: stateCfg, target: target,
		readOrder: func(_ context.Context, query dborderowner.EffectOrder) (dborderowner.QualificationOrder, error) {
			ledgerReads++
			if query != order {
				t.Fatal("qualification crossed the order scope")
			}
			return dborderowner.QualificationOrder{Accepted: accepted}, nil
		},
	}
	if state, err := reader.Read(t.Context(), order); err != nil || state.Current != accepted.Admission {
		t.Fatalf("unexpected qualification state: %+v, %v", state, err)
	}
	changes = func() { f.home = "other-home" }
	if state, err := reader.Read(t.Context(), order); !errors.Is(err, dborderowner.ErrDenied) || state != (dbordereffect.CNPGQualificationState{}) {
		t.Fatalf("qualification returned state after home changed: %+v, %v", state, err)
	}
	f.home = config.ControllerHomeAccountID
	changes = func() { f.target.TrustedBuildState.RequiredPlatforms[0] = "linux/arm64" }
	if state, err := reader.Read(t.Context(), order); !errors.Is(err, dborderowner.ErrDenied) || state != (dbordereffect.CNPGQualificationState{}) {
		t.Fatalf("qualification returned state after policy changed: %+v, %v", state, err)
	}
	if ledgerReads != 1 {
		t.Fatalf("failed qualification read reached the ledger, total reads %d", ledgerReads)
	}
}

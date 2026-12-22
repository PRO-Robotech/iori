// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeWorkloadPlanApprovalPostgres(t *testing.T) {
	admin, storage, confirmations := workloadplans.OpenFixture(t)
	a, f, plan := newNativePlanFixture(t, storage)
	query := effectreadback.WorkloadPlanQuery{Scope: plan.Scope, ProtectedTargets: []store.FenceTarget{plan.Target}, ComponentID: plan.ComponentID}
	assertEmpty := func(t *testing.T) {
		t.Helper()
		var count int
		if err := admin.QueryRow(t.Context(), "SELECT count(*) FROM iori_workload_plan.approved_plans").Scan(&count); err != nil || count != 0 {
			t.Fatalf("rejected approval left %d rows: %v", count, err)
		}
	}
	if got, err := a.ReadWorkloadPlan(t.Context(), query); got != nil || err != nil || f.bindingReads != 0 {
		t.Fatalf("passive cold plan read = %+v, %v, binding reads = %d", got, err, f.bindingReads)
	}
	if _, err := a.Approve(t.Context(), plan); err == nil {
		t.Fatal("approval without an applied projection succeeded")
	}
	assertEmpty(t)

	f.applyPolicy(t, nil)
	if _, err := a.Approve(t.Context(), plan); err == nil {
		t.Fatal("approval with the planned binding absent from the native ACL succeeded")
	}
	assertEmpty(t)
	f.applyPolicy(t, []vaultgrant.ACLProfile{{Path: plan.Render[0].VaultDataPath, Capability: "read"}})
	pinned := plan
	pinned.ACLDigest = f.revision.Digest
	for _, test := range []struct {
		name   string
		change func() func()
	}{
		{"Kaname exact binding denied", func() func() {
			f.bindingDenied = true
			return func() { f.bindingDenied = false }
		}},
		{"OpenBao entity changed", func() func() {
			f.nativeEntity = "unrelated-entity"
			return func() { f.nativeEntity = f.entity }
		}},
		{"Kubernetes delivery identity changed", func() func() {
			f.materialMatches = false
			return func() { f.materialMatches = true }
		}},
		{"accepted revision replaced", func() func() {
			f.target.Target.Revision = proto.Int64(12)
			return func() { f.target.Target.Revision = proto.Int64(11) }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Cleanup(test.change())
			if _, err := a.Approve(t.Context(), pinned); err == nil {
				t.Fatal("approval succeeded with mismatched live authority")
			}
			assertEmpty(t)
		})
	}

	first, err := a.Approve(t.Context(), plan)
	if err != nil || first.ApprovedAt.IsZero() {
		t.Fatalf("first native approval = %+v, %v", first, err)
	}
	second, err := a.Approve(t.Context(), pinned)
	if err != nil {
		t.Fatal(err)
	}
	if second.Selection != first.Selection || !bytes.Equal(second.Data, first.Data) || !second.ApprovedAt.Equal(first.ApprovedAt) {
		t.Fatal("exact replay changed the durable approval")
	}
	before := f.bindingReads
	got, err := a.ReadWorkloadPlan(t.Context(), query)
	if err != nil || got == nil || got.ACLDigest != f.revision.Digest || got.LaunchPlanDigest != plan.LaunchPlanDigest ||
		!got.MeasuredAt.Equal(first.ApprovedAt) || f.bindingReads != before {
		t.Fatalf("passive native receipt read = %+v, %v, binding reads = %d (was %d)", got, err, f.bindingReads, before)
	}
	var count int
	if err := admin.QueryRow(t.Context(), "SELECT count(*) FROM iori_workload_plan.approved_plans").Scan(&count); err != nil || count != 1 ||
		confirmations() < 3 {
		t.Fatalf("first approval and replay left %d rows and %d WAL confirmations: %v", count, confirmations(), err)
	}
}

func planDigest(char string) string { return "sha256:" + strings.Repeat(char, 64) }

type nativePlanFixture struct {
	key                  vaultprojection.ProjectionKey
	config               vaultprojection.Config
	entity, nativeEntity string
	bindingReads         int
	materialMatches      bool
	bindingDenied        bool
	target               *ioriv1.ControllerTarget
	image                registry.LaunchImage
	binding              vaultgrant.RuntimeBinding
	query                effectreadback.WorkloadFenceQuery
	revision             vaultprojection.Revision
	policy               vaultprojection.NativePolicy
}

func newNativePlanFixture(t *testing.T, storage effectreadback.ApprovedWorkloadPlanStore) (*workloadplanapproval.Approver, *nativePlanFixture, effectreadback.WorkloadPlan) {
	t.Helper()
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	target := store.FenceTarget{Kind: "workloads", TargetID: "worker-slot"}
	_, inventoryDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{target})
	key := workloadfence.Key{InstallationID: "installation", OwnerID: "owner", Address: address, TargetID: target.TargetID}
	pin := vaultprojection.WorkloadSlotConfig{Address: address, OwnerID: key.OwnerID, TargetID: target.TargetID, ComponentID: "worker", ClusterID: "cluster",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4",
		ServiceAccountID: "workload-sa", ClientID: "workload-client", ProfileID: "profile", ProfileDigest: planDigest("6"),
		VaultAudience: "urn:iori:vault:profile", FederationAudience: "https://kaname.test"}
	config := vaultprojection.Config{InstallationID: key.InstallationID, ProfileDigest: planDigest("1"),
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "managed", AuthMode: vaultkv.AuthProtectedOAuth}}
	var kv vaultkv.Client
	item := "icf-0123456789abcdefg"
	path, err := kv.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, Kind: vaultkv.KindConfig, ResourceID: item, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	f := &nativePlanFixture{key: vaultprojection.ProjectionKey{InstallationID: key.InstallationID, ProfileDigest: config.ProfileDigest,
		SubjectID: "service_account:" + pin.ServiceAccountID}, config: config, entity: "installed-entity", nativeEntity: "installed-entity",
		binding:         vaultgrant.RuntimeBinding{Kind: "config", ResourceID: item, Version: "2", Key: "mode", Path: "managed/data/" + path, PhysicalVersion: "1"},
		materialMatches: true}
	f.image = registry.LaunchImage{ManifestDigest: planDigest("2"), Platform: "linux/amd64",
		Reference: "registry.test/apps/worker@" + planDigest("2"), Config: []byte(`{"config":{"Entrypoint":["/app"]}}`)}
	f.image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(f.image.Config))
	declaration := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: pin.ComponentID, Kind: "worker", Image: f.image.Reference, Replicas: proto.Int32(1), Bindings: []*ioriv1.EnvBinding{
			{Kind: "config", EnvName: "MODE", Ref: &ioriv1.ExternalRef{Id: item, Version: "2"}, Key: "mode"},
		}},
	}}
	normalized, err := spec.NormalizeV1(declaration, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	f.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 7, Revision: proto.Int64(11), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		Current:   &ioriv1.SpecSnapshot{Revision: 11, Spec: declaration, NormalizationVersion: spec.Version3, SpecDigest: normalized.Digest},
		PlanState: "usable", ProtectedTargetsDigest: inventoryDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: target.Kind, TargetId: target.TargetID}},
	}
	renderer, err := deploymentrender.New(deploymentrender.Config{
		Key: key, Object: workloadfence.Object{Namespace: address.AccountID, NamespaceUID: pin.NamespaceUID,
			ClusterID: pin.ClusterID, Name: "worker", UID: "deployment-uid"},
		ComponentID: pin.ComponentID, ServiceAccountUID: pin.ServiceAccountUID, ImageSource: f, RuntimeClassName: "restricted",
		ReadOnlyRootFilesystem: true, CarrierImage: "registry.test/platform/launcher@" + planDigest("3"),
		RunAsUser: 10001, RunAsGroup: 10002, Labels: map[string]string{"app": "worker"},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := effectreadback.WorkloadPlan{Target: target, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest,
		ClusterID: pin.ClusterID, NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, VaultAudience: pin.VaultAudience,
		Bindings: []statusevidence.Binding{{Kind: "config", ID: item, Version: "2", Slot: "MODE"}},
		Render: []effectreadback.WorkloadRenderBinding{{Slot: "MODE", EnvName: "MODE", Key: "mode", FileName: "mode.json",
			VaultDataPath: f.binding.Path, VaultKVVersion: 1}},
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "worker-delivery", MaterialDigest: planDigest("a"),
			SubjectTokenAudience: "urn:iori:profile:subject", FederationTokenAudience: pin.FederationAudience}}
	plan.Scope, plan.LaunchPlanDigest, err = renderer.DeriveNativeLaunchPlan(t.Context(), key, f.target, deploymentrender.NativeLaunchInputs{
		Bindings: plan.Bindings, Render: plan.Render, VaultAudience: plan.VaultAudience,
		SubjectTokenAudience: plan.DirectDelivery.SubjectTokenAudience, FederationTokenAudience: pin.FederationAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.query = effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: plan.Scope, Target: target}
	slot, err := vaultprojection.NewDeploymentWorkloadSlot(config, pin, f, f, f, f, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := vaultprojection.NewWorkloadInventory(f.desired(nil), slot)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := vaultprojection.NewReader(config, f, f)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := vaultprojection.NewWorkloadPlanPolicy(inventory, slot, reader)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := workloadplanapproval.New(workloadplanapproval.Config{Key: key, ComponentID: pin.ComponentID, ProfileID: pin.ProfileID,
		Renderer: renderer, Targets: f, Policy: policy, Fence: f, Store: storage,
		Material: func(_ context.Context, got *effectreadback.WorkloadPlan) (bool, error) {
			return f.materialMatches && got.NamespaceUID == pin.NamespaceUID && got.ServiceAccountUID == pin.ServiceAccountUID &&
				got.DirectDelivery != nil && *got.DirectDelivery == *plan.DirectDelivery, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return approver, f, plan
}

func (f *nativePlanFixture) ReadWorkloadPlan(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	return nil, errors.New("first approval tried to read its own plan")
}

func (f *nativePlanFixture) ReadWorkloadProfile(context.Context, effectreadback.WorkloadProfileQuery) (*effectreadback.WorkloadPlan, error) {
	return nil, errors.New("first approval tried to read the profile of its own approval")
}

func (f *nativePlanFixture) GetTarget(_ context.Context, id string) (*ioriv1.ControllerTarget, error) {
	if id != f.query.Scope.Address.EnvironmentID {
		return nil, workloadfence.ErrDenied
	}
	return f.target, nil
}

func (f *nativePlanFixture) ReadWorkloadFence(_ context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	if q != f.query {
		return effectreadback.WorkloadFenceObservation{}, workloadfence.ErrDenied
	}
	return effectreadback.WorkloadFenceObservation{InventoryDigest: planDigest("b")}, nil
}

func (f *nativePlanFixture) ReadLaunchImage(_ context.Context, image, platform string) (registry.LaunchImage, error) {
	if image != f.image.Reference || platform != f.image.Platform {
		return registry.LaunchImage{}, workloadfence.ErrDenied
	}
	return f.image, nil
}

func (f *nativePlanFixture) AuthorizeRuntimeBindings(_ context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
	f.bindingReads++
	address := f.query.Scope.Address
	return !f.bindingDenied && jwsv1.ValidJTI(request.AttemptID) && request.SubjectID == f.key.SubjectID &&
		request.ClientID == "workload-client" && request.InstallationID == f.key.InstallationID && request.VaultProfileDigest == f.key.ProfileDigest &&
		request.Scope.AccountID == address.AccountID && request.Scope.ProjectID == address.ProjectID &&
		request.Scope.ApplicationID == address.ApplicationID && request.Scope.EnvironmentID == address.EnvironmentID &&
		request.Scope.AssignmentGeneration == "7" && request.Scope.Revision == "11" &&
		slices.Equal(request.Bindings, []vaultgrant.RuntimeBinding{f.binding}), nil
}

type nativePlanDesired struct{ vaultprojection.Desired }

func (d nativePlanDesired) ReadDesired(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
	return d.Desired, nil
}

func (f *nativePlanFixture) desired(rules []vaultgrant.ACLProfile) nativePlanDesired {
	return nativePlanDesired{vaultprojection.Desired{Key: f.key, EntityID: f.entity, Rules: rules}}
}

func (f *nativePlanFixture) applyPolicy(t *testing.T, rules []vaultgrant.ACLProfile) {
	t.Helper()
	reconciler, err := vaultprojection.NewReconciler(f.config, f, f, f.desired(rules))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(t.Context(), f.key); err != nil {
		t.Fatal(err)
	}
}

func (f *nativePlanFixture) ReadApplied(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Revision, error) {
	return f.revision, nil
}

func (f *nativePlanFixture) Apply(ctx context.Context, key vaultprojection.ProjectionKey, digest string,
	check func(context.Context) bool, action func(context.Context) (string, error),
) (vaultprojection.Revision, error) {
	if !check(ctx) {
		return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnchanged
	}
	applied, err := action(ctx)
	if err != nil || applied != digest || key != f.key {
		return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnavailable
	}
	f.revision = vaultprojection.Revision{Number: f.revision.Number + 1, Digest: applied}
	return f.revision, nil
}

func (f *nativePlanFixture) VerifyProfile(context.Context) error { return nil }

func (f *nativePlanFixture) ReadSubject(_ context.Context, subject string) (vaultprojection.VaultSubject, bool, error) {
	return vaultprojection.VaultSubject{EntityID: f.nativeEntity, EffectivePolicies: []string{vaultprojection.PolicyName(f.key)}},
		subject == f.key.SubjectID, nil
}

func (f *nativePlanFixture) ReadPolicy(_ context.Context, name string) (vaultprojection.NativePolicy, error) {
	if name != vaultprojection.PolicyName(f.key) {
		return vaultprojection.NativePolicy{}, vaultprojection.ErrProjectionUnavailable
	}
	if !f.policy.Found {
		return vaultprojection.NativePolicy{Name: name, Version: -1}, nil
	}
	return f.policy, nil
}

func (f *nativePlanFixture) WritePolicy(_ context.Context, before vaultprojection.NativePolicy, raw string) (vaultprojection.NativePolicy, error) {
	version := max(1, before.Version+1)
	f.policy = vaultprojection.NativePolicy{Name: before.Name, Document: raw, Found: true, Version: version, CASRequired: true}
	return f.policy, nil
}

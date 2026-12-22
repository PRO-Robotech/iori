// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestManagedDeploymentACLReconcilesBeforeApproval(t *testing.T) {
	fixture, slot, writer := managedDeploymentACLFixture(t)
	config := vaultgrant.ACLProfile{Path: secondRulePath, Capability: "read"}
	secret := vaultgrant.ACLProfile{Path: strings.Replace(firstRulePath, "acc-a", "acc-b", 1), Capability: "read"}
	want, valid := compileProjection(Desired{Key: slot.key, EntityID: projectionEntity, Rules: []vaultgrant.ACLProfile{config, secret}},
		slot.config.Endpoint.KVMount)
	if !valid {
		t.Fatal("invalid expected canonical policy")
	}
	revision, err := writer.Reconcile(t.Context(), slot.key)
	if err != nil || revision.Number != 1 || revision.Digest != want.digest || !slices.Equal(fixture.native.writes, []string{want.policy}) ||
		len(fixture.plansRead) != 0 || len(fixture.profilesRead) != 0 {
		t.Fatalf("reconciliation before any approval = %+v, %v, native writes %v", revision, err, fixture.native.writes)
	}
	if proofs, err := writer.reader.ReadVerified(t.Context(), slot.key, []vaultgrant.ACLProfile{config, secret}); err != nil || proofs != revision {
		t.Fatalf("WAL and native ACL proof = %+v, %v", proofs, err)
	}
	// Check initial intent, reservation, confirmed dispatch and publication.
	if len(fixture.requests) != 4 || len(fixture.identities) != 8 || len(fixture.fencesRead) != 8 {
		t.Fatalf("observations for each reconciliation phase: IAM %d, Kubernetes %d, fence %d",
			len(fixture.requests), len(fixture.identities), len(fixture.fencesRead))
	}
	challenges := make(map[string]struct{})
	for _, request := range fixture.requests {
		expectedScope := fixture.query.Scope
		expectedScope.LaunchPlanDigest = request.Scope.LaunchPlanDigest
		if !request.Scope.Valid() || request.Scope != expectedScope || request.Scope.LaunchPlanDigest == fixture.target.Current.SpecDigest ||
			request.SubjectID != slot.key.SubjectID || request.ClientID != slot.pin.ClientID ||
			!reflect.DeepEqual(request.Bindings, []RuntimeBinding{
				{Kind: "config", ResourceID: "icf-00000000000000000", Version: "2", Key: "mode", Path: config.Path, PhysicalVersion: "1"},
				{Kind: "secret", ResourceID: "ise-00000000000000000", Version: "1", Key: "password", Path: secret.Path, PhysicalVersion: "1"},
			}) {
			t.Fatalf("foreign scope, identity, or binding in live IAM request: %+v", request)
		}
		if _, seen := challenges[request.AttemptID]; request.AttemptID == "" || seen {
			t.Fatal("reused runtime authorization challenge")
		}
		challenges[request.AttemptID] = struct{}{}
	}
	for i, identity := range fixture.identities {
		expected := kubeobserve.ProfileIdentityQuery{
			ClusterID: slot.pin.ClusterID, AccountID: slot.pin.Address.AccountID, ApplicationID: slot.pin.Address.ApplicationID,
			NamespaceUID: kubeobserve.UID(slot.pin.NamespaceUID), ServiceAccountUID: kubeobserve.UID(slot.pin.ServiceAccountUID),
		}
		if identity != expected || fixture.fencesRead[i].Scope != fixture.delivery.Profile.Scope ||
			fixture.fencesRead[i].Target != fixture.delivery.Profile.Target {
			t.Fatal("fence or Kubernetes observation used a foreign lifetime")
		}
	}
	if proofReader, err := NewWorkloadReader(slot, writer.reader); proofReader != nil || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("reconcile-only slot became a workload grant source: %v", err)
	}
	if result, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query); result != nil || err != nil {
		t.Fatalf("strict proof source accepted ACL without a plan or material: %+v, %v", result, err)
	}

	fixture.allowed = false
	next, err := writer.Reconcile(t.Context(), slot.key)
	if err != nil || next.Number != 2 || next.Digest == revision.Digest || fixture.native.policy != `{"path":{}}` {
		t.Fatalf("IAM revocation left workload ACL in place: %+v, %v, writes %v", next, err, fixture.native.writes)
	}
}

func readTestPlanInventory(ctx context.Context, key ProjectionKey, inventory DesiredSource) (Desired, error) {
	return inventory.ReadDesired(ctx, key)
}

func testDatabaseNamespace(s workloaddelivery.Scope) string {
	return databaseidentity.OpenBaoNamespace(s.InstallationID, s.AccountID, s.ProjectID, s.ApplicationID, s.EnvironmentID)
}

func testDatabaseEnrollment() databaseidentity.OpenBaoEnrollment {
	return databaseidentity.OpenBaoEnrollment{Generation: "4502e5cf-b1b2-4895-80d4-251dd29c1376", NamespaceID: "ns-integration", MountAccessor: "kv_database"}
}

func TestManagedDeploymentACLChecksDatabasePreparationThroughReadback(t *testing.T) {
	f, original, _ := managedDeploymentACLFixture(t)
	config, pin := original.config, original.pin
	pin.ServiceAccountID, pin.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
	config.WorkloadClients = map[string]string{"service_account:" + pin.ServiceAccountID: pin.ClientID}
	config.DatabaseMounts = []string{"database"}
	selector := referencemeta.DatabaseWorkloadSelector{Slot: "DATABASE_URL", SourceID: "notes-db", Version: "issued-v2", Key: "dsn"}
	component := f.target.Current.Spec.Components[0]
	component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{Kind: "database", EnvName: selector.Slot,
		Ref: &ioriv1.ExternalRef{Id: selector.SourceID, Version: selector.Version}, Key: selector.Key})
	saveManagedACLSpec(t, f.target)
	vault := config.Endpoint
	vault.KVMount = "database"
	vault.Namespace = testDatabaseNamespace(original.deliveryScope(f.delivery.Profile.Scope, ""))
	fact := referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: vault, Enrollment: testDatabaseEnrollment(), SourceRevision: "2", SourceDigest: journalTestDigest("b"),
		Reference: workloaddelivery.Reference{Path: "database/data/notes-v2", Version: "7"}}
	var slot *WorkloadSlot
	var revoked bool
	readDatabase := databaseBindingFunc(func(_ context.Context, q referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, error) {
		expected := slot.deliveryScope(f.delivery.Profile.Scope, "")
		if !q.Preparing() || q.PrepareSpecDigest != f.target.Current.SpecDigest || q.Scope != expected || !q.Scope.ValidForPreparation() ||
			q.ServiceAccountID != pin.ServiceAccountID || q.ClientID != pin.ClientID ||
			!slices.Equal(q.Selectors, []referencemeta.DatabaseWorkloadSelector{selector}) {
			t.Fatal("managed policy used foreign selectors or the sealed database route")
		}
		if revoked {
			return nil, nil
		}
		return []referencemeta.DatabaseWorkloadBinding{fact}, nil
	})
	slot = newWorkloadSlot(config, pin, f, readDatabase)
	if slot == nil {
		t.Fatal("could not pin the database preparation authority")
	}
	slot.deploy = original.deploy
	inventory, err := NewWorkloadInventory(nil, slot)
	if err != nil {
		t.Fatal(err)
	}
	f.native.versioned = true
	native := &workloadPolicyFixture{reconcileTestVault: f.native, name: "iori-workload-v1-" + pin.ClientID}
	writer, err := NewReconciler(slot.config, f.journal, native, inventory)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	current, err := slot.managedDeployment(ctx)
	if err != nil || current == nil || len(current.databaseFacts) != 1 || slices.Contains(current.rules,
		vaultgrant.ACLProfile{Path: fact.Reference.Path, Capability: "read"}) {
		t.Fatalf("database preparation failed or exposed a child path in the primary ACL: %v", err)
	}
	plan := *f.delivery.Profile
	plan.LaunchPlanDigest, plan.ACLDigest = current.scope.LaunchPlanDigest, ""
	plan.Bindings, plan.Render, err = deploymentrender.ResolveNativeBindings(pin.Address, pin.ComponentID, config.Endpoint,
		config.DatabaseMounts, f.target, []referencemeta.DatabaseWorkloadBinding{fact}, slot.deliveryScope(f.delivery.Profile.Scope, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Reconcile(ctx, slot.key); err != nil {
		t.Fatal(err)
	}
	check := func() (WorkloadPlanPolicyEvidence, error) {
		return inventory.ReadManagedPlanPolicy(ctx, writer.reader, readTestPlanInventory, &plan)
	}
	if evidence, err := check(); err != nil || !evidence.valid() {
		t.Fatalf("did not verify database ACL before publishing the plan: %v", err)
	}
	position := slices.IndexFunc(plan.Render, func(entry effectreadback.WorkloadRenderBinding) bool { return entry.Slot == selector.Slot })
	accepted := plan.Render[position]
	plan.Render[position].VaultKVVersion = 8
	if _, err := check(); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("a different physical version was accepted under the same ACL: %v", err)
	}
	plan.Render[position] = accepted

	reads := len(f.requests)
	f.afterIAM = func() {
		if len(f.requests) == reads+2 {
			fact.SourceDigest = journalTestDigest("c")
		}
	}
	if _, err := check(); !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("an altered publication witness was accepted: %v", err)
	}
	f.afterIAM = nil
	revoked = true
	if _, err := writer.Reconcile(ctx, slot.key); err != nil || strings.Contains(f.native.policy, fact.Reference.Path) {
		t.Fatalf("a revoked database grant retained its ACL: %v", err)
	}
}

func TestManagedPlanPolicyRequiresCurrentLaunchAndAppliedACL(t *testing.T) {
	f, fixtureSlot, _ := managedDeploymentACLFixture(t)
	ctx := t.Context()
	slot := managedPolicyTestSlot(t, f, fixtureSlot)
	inventory, err := NewWorkloadInventory(nil, slot)
	if err != nil {
		t.Fatal(err)
	}
	f.native.versioned = true
	native := &workloadPolicyFixture{reconcileTestVault: f.native, name: "iori-workload-v1-" + slot.pin.ClientID}
	writer, err := NewReconciler(slot.config, f.journal, native, inventory)
	if err != nil {
		t.Fatal(err)
	}
	plan := managedPolicyTestPlan(t, f, slot)
	read := func() (WorkloadPlanPolicyEvidence, error) {
		return inventory.ReadManagedPlanPolicy(ctx, writer.reader, readTestPlanInventory, &plan)
	}
	if evidence, err := read(); evidence != (WorkloadPlanPolicyEvidence{}) || err == nil {
		t.Fatalf("unapplied policy = %+v, %v", evidence, err)
	}
	applied, err := writer.Reconcile(ctx, slot.key)
	if err != nil {
		t.Fatal(err)
	}
	requests, fences := len(f.requests), len(f.fencesRead)
	evidence, err := read()
	if evidence.Applied != applied || !evidence.valid() || evidence.ScopedDigest == applied.Digest || err != nil {
		t.Fatalf("applied policy = %+v, %v, want application revision %+v and a separate slot digest", evidence, err, applied)
	}
	if len(f.requests)-requests != 2 || len(f.fencesRead)-fences != 2 {
		t.Fatalf("want one fenced inventory derivation and independent IAM checks for derived and submitted bindings, got %d IAM and %d fence reads",
			len(f.requests)-requests, len(f.fencesRead)-fences)
	}
	for _, skip := range []InventoryRead{
		func(_ context.Context, key ProjectionKey, _ DesiredSource) (Desired, error) {
			return Desired{Key: key, WorkloadClientID: slot.pin.ClientID}, nil
		},
		func(ctx context.Context, key ProjectionKey, source DesiredSource) (Desired, error) {
			desired, _ := source.ReadDesired(ctx, key)
			return desired, ErrProjectionUnavailable
		},
	} {
		if got, err := inventory.ReadManagedPlanPolicy(ctx, writer.reader, skip, &plan); got != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionUnavailable) {
			t.Fatalf("accepted missing slot or failed key-history recheck: %+v, %v", got, err)
		}
	}
	plan.ACLDigest = applied.Digest
	if preserved, err := read(); preserved != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("application-wide digest accepted as a slot seal: %+v, %v", preserved, err)
	}
	plan.ACLDigest = evidence.ScopedDigest
	if preserved, err := read(); preserved != evidence || err != nil {
		t.Fatalf("plan with the exact scoped digest = %+v, %v", preserved, err)
	}
	originalLaunch := plan.LaunchPlanDigest
	plan.LaunchPlanDigest = journalTestDigest("e")
	if evidence, err := read(); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("different launch with the same ACL = %+v, %v", evidence, err)
	}
	plan.LaunchPlanDigest = originalLaunch
	plan.ACLDigest = journalTestDigest("f")
	if evidence, err := read(); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("approved plan with a different ACL = %+v, %v", evidence, err)
	}
	plan.ACLDigest = evidence.ScopedDigest
	f.allowed = false
	if evidence, err := read(); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("revoked IAM with the old live ACL = %+v, %v", evidence, err)
	}
}

type pairedSlotIdentity struct {
	WorkloadIdentityReader
	entered, peer chan struct{}
}

func (r *pairedSlotIdentity) Check(ctx context.Context, q kubeobserve.ProfileIdentityQuery) error {
	if r.entered != nil {
		close(r.entered)
		r.entered = nil
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.peer:
		}
	}
	return r.WorkloadIdentityReader.Check(ctx, q)
}

func TestManagedPlanJoinsBothEnvironmentReadsBeforePublishing(t *testing.T) {
	for _, failSibling := range []bool{false, true} {
		t.Run(fmt.Sprintf("siblingFailure=%t", failSibling), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first, a, _ := managedDeploymentACLFixture(t)
				second, b, _ := managedDeploymentACLFixtureForEnvironment(t, false, "ien-00000000000000001")
				selected, sibling := managedPolicyTestSlot(t, first, a), managedPolicyTestSlot(t, second, b)
				inventory, err := NewWorkloadInventory(nil, selected, sibling)
				if err != nil {
					t.Fatal(err)
				}
				one, two := make(chan struct{}), make(chan struct{})
				selected.deploy.managedACL.identity = &pairedSlotIdentity{first, one, two}
				sibling.deploy.managedACL.identity = &pairedSlotIdentity{second, two, one}
				if failSibling {
					second.identityErr = ErrProjectionUnavailable
				}
				snapshot := managedPlanSnapshot{policy: &WorkloadPlanPolicy{slot: selected, inventory: inventory}}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				desired, err := snapshot.ReadDesired(ctx, selected.key)
				if ctx.Err() != nil {
					t.Fatal("independent environment checks did not overlap")
				}
				if failSibling {
					if !errors.Is(err, ErrProjectionUnavailable) || snapshot.selected != nil || len(desired.Rules) != 0 {
						t.Fatalf("failed sibling yielded a partial inventory: %+v, %v", desired, err)
					}
					return
				}
				if err != nil || snapshot.selected == nil || desired.Key != selected.key ||
					len(first.identities) != 2 || len(second.identities) != 2 || len(desired.Rules) != 2*len(snapshot.selected.rules) {
					t.Fatalf("incomplete inventory or missing closing verification: %+v, %v", desired, err)
				}
			})
		})
	}
}

func TestManagedPlanPolicySurvivesSiblingEnvironmentACLChanges(t *testing.T) {
	f, first, _ := managedDeploymentACLFixture(t)
	sibling, second, _ := managedDeploymentACLFixtureForEnvironment(t, false, "ien-00000000000000001")
	slot := managedPolicyTestSlot(t, f, first)
	siblingSlot := managedPolicyTestSlot(t, sibling, second)
	if slot.key != siblingSlot.key || slot.pin.Address == siblingSlot.pin.Address {
		t.Fatal("expected different environments with one application policy")
	}
	inventory, err := NewWorkloadInventory(nil, slot, siblingSlot)
	if err != nil {
		t.Fatal(err)
	}
	f.native.versioned = true
	native := &workloadPolicyFixture{reconcileTestVault: f.native, name: "iori-workload-v1-" + slot.pin.ClientID}
	writer, err := NewReconciler(slot.config, f.journal, native, inventory)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	plan := managedPolicyTestPlan(t, f, slot)
	siblingPlan := managedPolicyTestPlan(t, sibling, siblingSlot)
	read := func(plan *effectreadback.WorkloadPlan) (WorkloadPlanPolicyEvidence, error) {
		return inventory.ReadManagedPlanPolicy(ctx, writer.reader, readTestPlanInventory, plan)
	}
	if _, err := writer.Reconcile(ctx, slot.key); err != nil {
		t.Fatal(err)
	}
	before, err := read(&plan)
	if err != nil || !before.valid() {
		t.Fatalf("first environment initial proof = %+v, %v", before, err)
	}
	siblingBefore, err := read(&siblingPlan)
	if err != nil || siblingBefore.Applied != before.Applied || siblingBefore.ScopedDigest == before.ScopedDigest {
		t.Fatalf("sibling environment proof = %+v, %v, first environment %+v", siblingBefore, err, before)
	}
	plan.ACLDigest = before.ScopedDigest
	siblingPlan.ACLDigest = before.ScopedDigest
	if evidence, err := read(&siblingPlan); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("a sibling's seal confirmed the wrong environment: %+v, %v", evidence, err)
	}

	oldPolicy := f.native.policy
	sibling.allowed = false
	if evidence, err := read(&plan); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("a stale application-wide policy confirmed scoped access: %+v, %v", evidence, err)
	}
	after, err := writer.Reconcile(ctx, slot.key)
	if err != nil || after.Number <= before.Applied.Number || after.Digest == before.Applied.Digest {
		t.Fatalf("application ACL did not change after sibling withdrawal: %+v, %v", after, err)
	}
	current, err := read(&plan)
	if err != nil || current.Applied != after || current.ScopedDigest != plan.ACLDigest {
		t.Fatalf("unchanged environment could not use its original plan after sibling withdrawal: %+v, %v", current, err)
	}
	f.native.policy = oldPolicy
	if evidence, err := read(&plan); evidence != (WorkloadPlanPolicyEvidence{}) || !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("live OpenBao policy drift confirmed scoped access: %+v, %v", evidence, err)
	}
}

func managedPolicyTestSlot(t *testing.T, fixture *managedACLFixture, source *WorkloadSlot) *WorkloadSlot {
	t.Helper()
	config, pin := source.config, source.pin
	pin.ServiceAccountID, pin.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
	config.WorkloadClients = map[string]string{"service_account:" + pin.ServiceAccountID: pin.ClientID}
	slot := newWorkloadSlot(config, pin, fixture, nil)
	if slot == nil {
		t.Fatal("could not pin test workload slot")
	}
	slot.deploy = source.deploy
	return slot
}

func managedPolicyTestPlan(t *testing.T, fixture *managedACLFixture, slot *WorkloadSlot) effectreadback.WorkloadPlan {
	t.Helper()
	current, err := slot.managedDeployment(t.Context())
	if err != nil || current == nil {
		t.Fatalf("managed deployment = %+v, %v", current, err)
	}
	selection, err := slot.selectDeployment(t.Context())
	if err != nil || selection == nil {
		t.Fatalf("selection = %+v, %v", selection, err)
	}
	bindings, render, err := deploymentrender.ResolveNativeBindings(slot.pin.Address, slot.pin.ComponentID, slot.config.Endpoint, nil, fixture.target, nil, workloaddelivery.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	plan := *fixture.delivery.Profile
	plan.Scope, plan.Target = selection.scope, selection.workload
	plan.Bindings, plan.Render = bindings, render
	plan.LaunchPlanDigest, plan.ACLDigest = current.scope.LaunchPlanDigest, ""
	return plan
}

func TestManagedDeploymentACLReconcilesFederatedKeyInClosedCatalog(t *testing.T) {
	f, old, _ := managedDeploymentACLFixture(t)
	config, pin := old.config, old.pin
	pin.ServiceAccountID, pin.ClientID = "sva0123456789abcdefg", "soc0123456789abcdefg"
	config.WorkloadClients = map[string]string{"service_account:" + pin.ServiceAccountID: pin.ClientID}
	slot := newWorkloadSlot(config, pin, f, nil)
	if slot == nil {
		t.Fatal("could not pin test workload slot")
	}
	slot.deploy = old.deploy
	authority := catalogCandidateReader(func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		t.Fatal("workload policy depends on the user catalog")
		return nil, nil
	})
	catalog, err := NewCatalogSource(config, Catalog{Version: 1, Subjects: []CatalogSubject{}}, map[string]string{}, authority, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := NewWorkloadInventory(catalog, slot)
	if err != nil {
		t.Fatal(err)
	}
	f.native.versioned = true
	native := &workloadPolicyFixture{reconcileTestVault: f.native, name: "iori-workload-v1-" + pin.ClientID}
	writer, err := NewReconciler(config, f.journal, native, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ReconcileCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	initial := f.journal.revision
	if initial.Number != 1 || !slices.Equal(f.native.writeVersions, []int{-1}) {
		t.Fatalf("initial workload projection = %+v, CAS %v", initial, f.native.writeVersions)
	}
	if got, err := writer.reader.ReadVerified(t.Context(), slot.key,
		[]vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "read"}}); got != initial || err != nil {
		t.Fatalf("read-back did not verify the exact workload CAS policy: %+v, %v", got, err)
	}
	native.profileErr = errVaultMetadataDrift
	if err := writer.ReconcileCatalog(t.Context(), catalog); !errors.Is(err, ErrProjectionUnavailable) || len(f.native.writes) != 1 {
		t.Fatalf("role drift changed the policy: %v, writes %v", err, f.native.writes)
	}
	native.profileErr, f.allowed = nil, false
	if err := writer.ReconcileCatalog(t.Context(), catalog); err != nil || f.native.policy != `{"path":{}}` ||
		!slices.Equal(f.native.writeVersions, []int{-1, 1}) || f.journal.revision.Number != 2 || f.journal.revision.Digest == initial.Digest {
		t.Fatalf("workload revocation not confirmed: %v, %+v, CAS %v", err, f.journal.revision, f.native.writeVersions)
	}
}

type workloadPolicyFixture struct {
	*reconcileTestVault
	name       string
	profileErr error
}

func (f *workloadPolicyFixture) VerifyWorkloadProfile(context.Context) error { return f.profileErr }

func (f *workloadPolicyFixture) ReadSubject(context.Context, string) (VaultSubject, bool, error) {
	return VaultSubject{}, false, errors.New("workload policy used provisioned entity")
}

func (f *workloadPolicyFixture) ReadPolicy(ctx context.Context, name string) (NativePolicy, error) {
	if name != f.name {
		return NativePolicy{}, errVaultMetadataScope
	}
	return f.reconcileTestVault.ReadPolicy(ctx, name)
}

func TestManagedDeploymentACLRejectsUnprovenCandidate(t *testing.T) {
	for _, tc := range []struct {
		test string
		edit func(*testing.T, *managedACLFixture)
	}{
		{"foreign target", func(_ *testing.T, f *managedACLFixture) {
			f.target.Target.Address.ProjectId = "foreign"
		}},
		{"edited spec under saved digest", func(_ *testing.T, f *managedACLFixture) {
			f.target.Current.Spec.Components[0].Bindings[0].Ref.Version = "3"
		}},
		{"unverified OCI image", func(_ *testing.T, f *managedACLFixture) {
			f.image.ManifestDigest = ""
		}},
		{"target changes during IAM", func(_ *testing.T, f *managedACLFixture) {
			f.afterIAM = func() { f.target.Target.Mode = "pending_barrier" }
		}},
		{"fence changes during IAM", func(_ *testing.T, f *managedACLFixture) {
			f.afterIAM = func() { f.fenceDigest = journalTestDigest("8") }
		}},
		{"Kubernetes unavailable during IAM", func(_ *testing.T, f *managedACLFixture) {
			f.afterIAM = func() { f.identityErr = errors.New("Kubernetes unavailable") }
		}},
	} {
		t.Run(tc.test, func(t *testing.T) {
			fixture, slot, writer := managedDeploymentACLFixture(t)
			tc.edit(t, fixture)
			_, err := writer.Reconcile(t.Context(), slot.key)
			if !errors.Is(err, ErrProjectionUnavailable) || len(fixture.native.writes) != 0 {
				t.Fatalf("unproven candidate changed the ACL: %v, native writes %v", err, fixture.native.writes)
			}
		})
	}
	t.Run("database metadata requires approval", func(t *testing.T) {
		fixture, slot, writer := managedDeploymentACLFixture(t)
		if _, err := writer.Reconcile(t.Context(), slot.key); err != nil {
			t.Fatal(err)
		}
		version := fixture.target.Current.Revision + 1
		fixture.target.Target.Revision, fixture.target.Current.Revision = proto.Int64(version), version
		fixture.target.Current.Spec.Components[0].Bindings[0] = &ioriv1.EnvBinding{EnvName: "DB_USER", Kind: "database",
			Ref: &ioriv1.ExternalRef{Id: "ido-00000000000000000", Version: "2"}, Key: "username"}
		saveManagedACLSpec(t, fixture.target)
		fixture.fenceDigest = journalTestDigest("b")
		calls := len(fixture.requests)
		if _, err := writer.Reconcile(t.Context(), slot.key); err != nil || fixture.native.policy != `{"path":{}}` ||
			len(fixture.requests) != calls {
			t.Fatalf("unproven database scope retained a managed policy: %v, native writes %v", err, fixture.native.writes)
		}
	})

	t.Run("replaced service account denies all managed grants", func(t *testing.T) {
		fixture, slot, writer := managedDeploymentACLFixture(t)
		fixture.afterIAM = func() { fixture.identityErr = kubeobserve.ErrProfileIdentityMismatch }
		if _, err := writer.Reconcile(t.Context(), slot.key); err != nil || fixture.native.policy != `{"path":{}}` {
			t.Fatalf("replaced identity result = %v, native writes %v", err, fixture.native.writes)
		}
	})

	t.Run("confirmed withdrawal clears ACL after a transport failure", func(t *testing.T) {
		fixture, slot, writer := managedDeploymentACLFixture(t)
		if _, err := writer.Reconcile(t.Context(), slot.key); err != nil {
			t.Fatal(err)
		}
		old := fixture.native.policy
		fixture.targetErr = vaultkv.ErrUnavailable
		if _, err := writer.Reconcile(t.Context(), slot.key); !errors.Is(err, ErrProjectionUnavailable) || fixture.native.policy != old {
			t.Fatalf("uncertain state changed the policy: %v, %s", err, fixture.native.policy)
		}
		fixture.targetErr = vaultgrant.ErrWorkloadTargetWithdrawn
		if _, err := writer.Reconcile(t.Context(), slot.key); err != nil || fixture.native.policy != `{"path":{}}` {
			t.Fatalf("verified withdrawal did not clear the policy: %v, %s", err, fixture.native.policy)
		}
	})
}

func TestManagedDeploymentACLRequiresExactFenceIdentity(t *testing.T) {
	const replacementUID = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name      string
		afterIAM  bool
		denied    bool
		editFence func(*managedACLFixture)
	}{
		{name: "missing opening identity", editFence: func(f *managedACLFixture) { f.fenceIdentity = workloadfence.WorkloadIdentity{} }},
		{name: "wrong cluster", editFence: func(f *managedACLFixture) { f.fenceIdentity.ClusterID = "another-cluster" }},
		{name: "namespace replaced", editFence: func(f *managedACLFixture) { f.fenceIdentity.NamespaceUID = replacementUID }},
		{name: "deployment replaced during IAM", afterIAM: true, editFence: func(f *managedACLFixture) { f.fenceIdentity.DeploymentUID = replacementUID }},
		{name: "service account replaced during IAM", afterIAM: true, editFence: func(f *managedACLFixture) { f.fenceIdentity.ServiceAccountUID = replacementUID }},
		{name: "closing fence unavailable", afterIAM: true, editFence: func(f *managedACLFixture) { f.fenceErr = ErrProjectionUnavailable }},
		{name: "partial proof after IAM denial", afterIAM: true, denied: true, editFence: func(f *managedACLFixture) { f.fenceIdentity.ServiceAccountUID = "" }},
		{name: "proved IAM denial", denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, slot, writer := managedDeploymentACLFixtureWithFence(t, true)
			revision, err := writer.Reconcile(t.Context(), slot.key)
			if err != nil || revision.Number != 1 || f.native.policy == `{"path":{}}` || len(f.identities) != 0 ||
				len(f.fencesRead) != 8 || len(f.requests) != 4 {
				t.Fatalf("initial fence identity did not authorize the exact policy: %+v, %v", revision, err)
			}
			oldPolicy, oldWrites, oldIAM := f.native.policy, len(f.native.writes), len(f.requests)
			f.allowed = !tc.denied
			if tc.afterIAM {
				f.afterIAM = func() { tc.editFence(f) }
			} else if tc.editFence != nil {
				tc.editFence(f)
			}
			_, err = writer.Reconcile(t.Context(), slot.key)
			if tc.editFence == nil {
				if err != nil || f.native.policy != `{"path":{}}` || len(f.identities) != 0 {
					t.Fatalf("confirmed identity and IAM denial did not withdraw rules: %v", err)
				}
				return
			}
			wantNewIAM := 0
			if tc.afterIAM {
				wantNewIAM = 1
			}
			if !errors.Is(err, ErrProjectionUnavailable) || f.native.policy != oldPolicy || len(f.native.writes) != oldWrites ||
				len(f.identities) != 0 || len(f.requests) != oldIAM+wantNewIAM {
				t.Fatalf("unverified fence identity changed the policy or IAM checks: %v", err)
			}
		})
	}
}

type managedACLFixture struct {
	*workloadDeploymentFixture
	allowed       bool
	afterIAM      func()
	identityErr   error
	identities    []kubeobserve.ProfileIdentityQuery
	image         registry.LaunchImage
	fenceIdentity workloadfence.WorkloadIdentity
	fenceErr      error
}

func (f *managedACLFixture) AuthorizeRuntimeBindings(_ context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
	f.requests = append(f.requests, request)
	if f.afterIAM != nil {
		f.afterIAM()
	}
	return f.allowed, nil
}

func (f *managedACLFixture) Check(_ context.Context, query kubeobserve.ProfileIdentityQuery) error {
	f.identities = append(f.identities, query)
	return f.identityErr
}

func (f *managedACLFixture) ReadWorkloadFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	fence, err := f.workloadDeploymentFixture.ReadWorkloadFence(ctx, query)
	if err != nil {
		return effectreadback.WorkloadFenceObservation{}, err
	}
	fence.WorkloadIdentity = f.fenceIdentity
	return fence, f.fenceErr
}

func (f *managedACLFixture) ReadLaunchImage(context.Context, string, string) (registry.LaunchImage, error) {
	return f.image, nil
}

func managedDeploymentACLFixture(t *testing.T) (*managedACLFixture, *WorkloadSlot, *Reconciler) {
	t.Helper()
	return managedDeploymentACLFixtureWithFence(t, false)
}

func managedDeploymentACLFixtureWithFence(t *testing.T, useFenceIdentity bool) (*managedACLFixture, *WorkloadSlot, *Reconciler) {
	t.Helper()
	return managedDeploymentACLFixtureForEnvironment(t, useFenceIdentity, "")
}

func managedDeploymentACLFixtureForEnvironment(t *testing.T, useFenceIdentity bool, environment string) (*managedACLFixture, *WorkloadSlot, *Reconciler) {
	t.Helper()
	f := &managedACLFixture{workloadDeploymentFixture: newWorkloadDeploymentFixture(t), allowed: true}
	f.approved, f.live = nil, nil
	*f.journal = reconcileTestJournal{}
	f.native.policy = ""
	config, pin := f.reader.slot.config, f.reader.slot.pin
	if environment != "" {
		pin.Address.EnvironmentID = environment
		f.target.Target.Address.EnvironmentId = environment
	}
	imageConfig := []byte(`{"os":"linux","architecture":"amd64","config":{"Entrypoint":["/worker"]}}`)
	manifest := journalTestDigest("a")
	f.image = registry.LaunchImage{Reference: "registry.example/tenant/worker@" + manifest, Platform: "linux/amd64", ManifestDigest: manifest,
		ConfigDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(imageConfig)), Config: imageConfig}
	f.target.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: pin.ComponentID, Kind: "worker", Image: f.image.Reference, Replicas: proto.Int32(1), Bindings: []*ioriv1.EnvBinding{
			{EnvName: "PASSWORD", Kind: "secret", Ref: &ioriv1.ExternalRef{Id: "ise-00000000000000000", Version: "1"}, Key: "password"},
			{EnvName: "MODE", Kind: "config", Ref: &ioriv1.ExternalRef{Id: "icf-00000000000000000", Version: "2"}, Key: "mode"},
		},
	}}}
	saveManagedACLSpec(t, f.target)
	render := deploymentrender.Config{
		Key: workloadfence.Key{InstallationID: config.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address},
		Object: workloadfence.Object{ClusterID: pin.ClusterID, Namespace: pin.Address.AccountID, NamespaceUID: pin.NamespaceUID,
			Name: "installed", UID: "5109bf52-d02b-4af5-be60-bf6cefe901b5"},
		ComponentID: pin.ComponentID, ServiceAccountUID: pin.ServiceAccountUID, CarrierImage: "registry.example/iori/launcher@" + journalTestDigest("b"),
		RuntimeClassName: "restricted", ReadOnlyRootFilesystem: true, Labels: map[string]string{"app": "native"},
		RunAsUser: 1000, RunAsGroup: 1000, ImageSource: f,
	}
	var identity WorkloadIdentityReader = f
	if useFenceIdentity {
		identity = nil
		f.fenceIdentity = workloadfence.WorkloadIdentity{ClusterID: pin.ClusterID, NamespaceUID: pin.NamespaceUID,
			DeploymentUID: render.Object.UID, ServiceAccountUID: pin.ServiceAccountUID}
	}
	slot, err := NewManagedDeploymentACLSlot(config, pin, f, f, f, identity, render, f.delivery.Profile.DirectDelivery.SubjectTokenAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := NewWorkloadInventory(&reconcileTestSource{key: slot.key}, slot)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := NewReconciler(config, f.journal, f.native, inventory)
	if err != nil {
		t.Fatal(err)
	}
	return f, slot, writer
}

func saveManagedACLSpec(t *testing.T, target *ioriv1.ControllerTarget) {
	t.Helper()
	current := target.Current
	normalized, err := spec.NormalizeV1(current.Spec, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	current.NormalizationVersion, current.Spec, current.SpecDigest = spec.Version3, normalized.Spec, normalized.Digest
}

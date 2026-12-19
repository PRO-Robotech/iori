// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseWorkloadApprovalDerivesWholeBatch(t *testing.T) {
	for _, role := range []referencemeta.DatabaseOwnerRole{referencemeta.DatabaseProvisionerRole, referencemeta.DatabaseVerifierRole} {
		t.Run(string(role), func(t *testing.T) {
			f := newWorkloadApprovalFixture(t, role)
			slices.Reverse(f.request.Query.Selectors)
			result, err := f.approve(t)
			if err != nil || len(result.Slots) != 2 || f.targetReads != 2 || f.checked == nil ||
				f.launchKey != f.cfg.Key || f.launchComponent != f.cfg.ComponentID || f.launchProfile != f.cfg.ProfileID ||
				f.materialQuery.ServiceAccountUID != kubeobserve.UID(f.cfg.ServiceAccountUID) ||
				f.materialConfigMap != f.plan.DirectDelivery.ConfigMap || f.checked.Scope != f.request.Query.Scope ||
				f.checked.ServiceAccountID != f.cfg.ServiceAccountID || f.checked.ClientID != f.cfg.ClientID ||
				f.checked.Vault != f.cfg.DatabaseVault || result.Vault != f.cfg.DatabaseVault ||
				!slices.Equal(result.Slots, f.checked.Slots) || !result.ExpiresAt.Equal(f.grantExpiry) {
				t.Fatalf("approval did not bind all native evidence: result=%+v error=%v", result, err)
			}
			if slot := result.Slots[0]; slot.Selector.Key != "dsn" ||
				slot.Reference != (workloaddelivery.Reference{Path: "database/data/env/binding", Version: "7"}) {
				t.Fatalf("approval did not derive the sealed reference: %+v", slot)
			}
		})
	}
}

func TestDatabaseWorkloadApprovalRejectsInvalidEvidence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mutate      func(*workloadApprovalFixture)
		unavailable bool
		grantsRead  bool
	}{
		{"declaration peer", func(f *workloadApprovalFixture) { f.request.Peer.Role = referencemeta.DatabaseDeclarationRole }, false, false},
		{"wrong workload account", func(f *workloadApprovalFixture) { f.request.Query.ServiceAccountID = "foreign" }, false, false},
		{"wrong client", func(f *workloadApprovalFixture) { f.request.Query.ClientID = "foreign" }, false, false},
		{"stale assignment", func(f *workloadApprovalFixture) { f.request.Query.Scope.AssignmentGeneration = "6" }, false, false},
		{"stale revision", func(f *workloadApprovalFixture) { f.request.Query.Scope.Revision = "10" }, false, false},
		{"wrong launch digest", func(f *workloadApprovalFixture) { f.request.Query.Scope.LaunchPlanDigest = testApprovalDigest("a") }, false, false},
		{"incomplete batch", func(f *workloadApprovalFixture) { f.request.Query.Selectors = f.request.Query.Selectors[:1] }, false, false},
		{"duplicate selector", func(f *workloadApprovalFixture) { f.request.Query.Selectors[1] = f.request.Query.Selectors[0] }, false, false},
		{"extra selector", func(f *workloadApprovalFixture) {
			f.request.Query.Selectors = append(f.request.Query.Selectors, referencemeta.DatabaseWorkloadSelector{Slot: "EXTRA", SourceID: "source", Version: "initial", Key: "other"})
		}, false, false},
		{"wrong key", func(f *workloadApprovalFixture) { f.request.Query.Selectors[1].Key = "other" }, false, false},
		{"pending barrier", func(f *workloadApprovalFixture) { f.target.Target.Mode = "pending_barrier" }, true, false},
		{"outdated placement", func(f *workloadApprovalFixture) { f.target.PlanState = "outdated" }, true, false},
		{"inventory digest", func(f *workloadApprovalFixture) { f.target.ProtectedTargetsDigest = testApprovalDigest("a") }, true, false},
		{"Plan/Profile corroboration unavailable", func(f *workloadApprovalFixture) { f.launchErr = errors.New("uncorroborated plan") }, true, false},
		{"foreign mount", func(f *workloadApprovalFixture) {
			f.plan.Render[0].VaultDataPath = "foreign/data/env/binding"
		}, true, false},
		{"missing render", func(f *workloadApprovalFixture) {
			f.plan.Render = f.plan.Render[:2]
		}, true, false},
		{"render differs from sealed material", func(f *workloadApprovalFixture) {
			f.plan.Render[0].VaultKVVersion = 8
		}, false, false},
		{"wrong live material digest", func(f *workloadApprovalFixture) { f.material.OwnerCA = []byte("different") }, false, false},
		{"material identity mismatch", func(f *workloadApprovalFixture) { f.materialErr = kubeobserve.ErrProfileIdentityMismatch }, false, false},
		{"material unavailable", func(f *workloadApprovalFixture) { f.materialErr = errors.New("unavailable") }, true, false},
		{"provider revoked", func(f *workloadApprovalFixture) { f.grantAllowed = false }, false, true},
		{"provider unavailable", func(f *workloadApprovalFixture) { f.grantErr = errors.New("unavailable") }, true, true},
		{"provider expired", func(f *workloadApprovalFixture) { f.grantExpiry = time.Time{} }, true, true},
		{"closing target changed", func(f *workloadApprovalFixture) {
			f.onGrant = func() { f.target.Current.SpecDigest = testApprovalDigest("f") }
		}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkloadApprovalFixture(t, referencemeta.DatabaseVerifierRole)
			tc.mutate(f)
			result, err := f.approve(t)
			if result.Slots != nil || (f.checked != nil) != tc.grantsRead ||
				(tc.unavailable && !errors.Is(err, dborderowner.ErrUnavailable)) || (!tc.unavailable && err != nil) {
				t.Fatalf("approval issued on unavailable or denied evidence: result=%+v error=%v providerRead=%t", result, err, f.checked != nil)
			}
		})
	}
}

func TestDatabaseWorkloadApprovalBindsMaterialKanameIdentity(t *testing.T) {
	for _, field := range []string{"subject", "client"} {
		t.Run(field, func(t *testing.T) {
			f := newWorkloadApprovalFixture(t, referencemeta.DatabaseVerifierRole)
			if field == "subject" {
				f.config.Delivery.SubjectID = "service_account:other"
			} else {
				f.config.Delivery.KeyID = "other"
			}
			f.sealMaterial(t)
			result, err := f.approve(t)
			if err != nil || result.Slots != nil || f.checked != nil {
				t.Fatalf("an independently sealed material for another Kaname identity obtained approval: %v", err)
			}
		})
	}
}

type workloadApprovalFixture struct {
	cfg               DatabaseWorkloadApprovalConfig
	request           referencemeta.DatabaseWorkloadCheck
	target            *ioriv1.ControllerTarget
	targetReads       int
	plan              *effectreadback.WorkloadPlan
	launchKey         workloadfence.Key
	launchComponent   string
	launchProfile     string
	launchErr         error
	materialQuery     kubeobserve.ProfileIdentityQuery
	materialConfigMap string
	config            workloaddelivery.FileConfig
	material          kubeobserve.DeliveryMaterial
	materialErr       error
	checked           *DatabaseWorkloadGrant
	grantAllowed      bool
	grantExpiry       time.Time
	grantErr          error
	onGrant           func()
}

func newWorkloadApprovalFixture(t *testing.T, role referencemeta.DatabaseOwnerRole) *workloadApprovalFixture {
	t.Helper()
	address := store.Address{AccountID: "acc-b", ProjectID: "proj", ApplicationID: "iap-00000000000000000", EnvironmentID: "ien-00000000000000000"}
	target := store.FenceTarget{Kind: "workloads", TargetID: "workloads-a"}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{target})
	if !ok {
		t.Fatal("bad inventory fixture")
	}
	f := &workloadApprovalFixture{grantAllowed: true, grantExpiry: time.Now().UTC().Add(1500 * time.Millisecond)}
	f.cfg = DatabaseWorkloadApprovalConfig{
		Key:         workloadfence.Key{InstallationID: "installation", OwnerID: "workload-owner", TargetID: target.TargetID, Address: address},
		ComponentID: "worker", ClusterID: "cluster-a",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4",
		ServiceAccountID: "workload-sa", ClientID: "vault-client", ProfileID: "profile-11", ProfileDigest: testApprovalDigest("a"),
		VaultAudience: "urn:vault:workload", FederationAudience: "https://kaname.test",
		DatabaseVault: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", Namespace: "tenant", AuthMode: vaultkv.AuthProtectedOAuth},
		Targets:       f, Launch: f, Material: f, Authorize: f.checkGrant,
	}
	f.plan = &effectreadback.WorkloadPlan{
		Scope:  statusevidence.Scope{Address: address, AssignmentGeneration: 7, SpecRevision: 11, ProtectedTargetsDigest: digest},
		Target: target, ComponentID: f.cfg.ComponentID, ProfileID: f.cfg.ProfileID, ClusterID: f.cfg.ClusterID,
		NamespaceUID: f.cfg.NamespaceUID, ServiceAccountUID: f.cfg.ServiceAccountUID,
		VaultAudience: f.cfg.VaultAudience, ACLDigest: testApprovalDigest("b"), ProfileDigest: f.cfg.ProfileDigest,
		LaunchPlanDigest: testApprovalDigest("c"), SnapshotID: "plan-snapshot",
		Bindings: []statusevidence.Binding{
			{Kind: "database", ID: "source", Version: "initial", Slot: "DB_DSN"},
			{Kind: "database", ID: "source", Version: "initial", Slot: "DB_CA"},
			{Kind: "config", ID: "icf-00000000000000000", Version: "2", Slot: "MODE"},
		},
		Render: []effectreadback.WorkloadRenderBinding{
			{Slot: "DB_DSN", EnvName: "DB_DSN", VaultDataPath: "database/data/env/binding", VaultKVVersion: 7, Key: "dsn", FileName: "dsn", DatabaseBindingDigest: testApprovalDigest("1")},
			{Slot: "DB_CA", EnvName: "DB_CA", VaultDataPath: "database/data/env/binding", VaultKVVersion: 7, Key: "ca", FileName: "ca", DatabaseBindingDigest: testApprovalDigest("2")},
			{Slot: "MODE", EnvName: "MODE", VaultDataPath: "iori/data/env/config", VaultKVVersion: 1, Key: "mode", FileName: "mode"},
		},
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "test-delivery", MaterialDigest: testApprovalDigest("d"),
			SubjectTokenAudience: "urn:iori:subject:11", FederationTokenAudience: f.cfg.FederationAudience},
	}
	scope := workloaddelivery.Scope{
		InstallationID: f.cfg.Key.InstallationID, ClusterID: f.cfg.ClusterID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: f.cfg.ComponentID, NamespaceUID: f.cfg.NamespaceUID, ServiceAccountUID: f.cfg.ServiceAccountUID,
		ProfileID: f.cfg.ProfileID, ProfileDigest: f.cfg.ProfileDigest, LaunchPlanDigest: f.plan.LaunchPlanDigest,
		VaultNamespace: f.cfg.DatabaseVault.Namespace, AssignmentGeneration: "7", Revision: "11",
	}
	f.request = referencemeta.DatabaseWorkloadCheck{
		Peer: referencemeta.DatabaseOwnerPeer{Role: role},
		Query: referencemeta.DatabaseWorkloadQuery{Scope: scope, ServiceAccountID: f.cfg.ServiceAccountID, ClientID: f.cfg.ClientID,
			Selectors: []referencemeta.DatabaseWorkloadSelector{
				{Slot: "DB_DSN", SourceID: "source", Version: "initial", Key: "dsn"},
				{Slot: "DB_CA", SourceID: "source", Version: "initial", Key: "ca"},
			}},
	}
	revision := f.plan.Scope.SpecRevision
	f.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: f.plan.Scope.AssignmentGeneration, Revision: &revision,
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: revision, Spec: &ioriv1.ApplicationSpec{}, SpecDigest: testApprovalDigest("e")},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: target.Kind, TargetId: target.TargetID}}, ProtectedTargetsDigest: digest,
	}
	f.config = workloaddelivery.FileConfig{
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected: &workloaddelivery.ProtectedOwner{
			Origin: "https://delivery.example", FederationTokenAudience: f.cfg.FederationAudience,
		},
		Delivery: workloaddelivery.Config{
			Version: 1, Scope: scope, KanameOrigin: "https://kaname.test", VaultOrigin: f.cfg.DatabaseVault.Origin,
			SubjectTokenAudience: f.plan.DirectDelivery.SubjectTokenAudience, VaultAudience: f.cfg.VaultAudience,
			Issuer: f.cfg.FederationAudience, SubjectID: "service_account:" + f.cfg.ServiceAccountID, KeyID: f.cfg.ClientID,
			Bindings: []workloaddelivery.Binding{
				{Kind: "database", Key: "dsn", FileName: "dsn", DatabaseBindingDigest: testApprovalDigest("1"), Reference: workloaddelivery.Reference{Path: "database/data/env/binding", Version: "7"}},
				{Kind: "database", Key: "ca", FileName: "ca", DatabaseBindingDigest: testApprovalDigest("2"), Reference: workloaddelivery.Reference{Path: "database/data/env/binding", Version: "7"}},
				{Kind: "config", Key: "mode", FileName: "mode", Reference: workloaddelivery.Reference{Path: "iori/data/env/config", Version: "1"}},
			},
		},
	}
	f.sealMaterial(t)
	return f
}

func (f *workloadApprovalFixture) sealMaterial(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.material = kubeobserve.DeliveryMaterial{Config: raw, OwnerCA: []byte("sealed owner trust")}
	f.plan.DirectDelivery.MaterialDigest = workloaddelivery.ProtectedMaterialDigest(raw, f.material.OwnerCA)
}

func (f *workloadApprovalFixture) approve(t *testing.T) (dborderowner.DatabaseWorkloadApproval, error) {
	t.Helper()
	approve, err := NewDatabaseWorkloadApprover(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return approve(context.Background(), f.request)
}

func (f *workloadApprovalFixture) GetTarget(_ context.Context, id string) (*ioriv1.ControllerTarget, error) {
	f.targetReads++
	if id != f.cfg.Key.Address.EnvironmentID {
		return nil, errors.New("foreign target")
	}
	return f.target, nil
}

func (f *workloadApprovalFixture) ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, component, profile string,
	observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error,
) error {
	f.launchKey, f.launchComponent, f.launchProfile = key, component, profile
	target, err := f.GetTarget(ctx, key.Address.EnvironmentID)
	if err != nil {
		return err
	}
	if target.GetPlanState() != "usable" || target.GetTarget().GetMode() != "active" {
		return errors.New("no active launch")
	}
	if err := observe(ctx, target, f.plan); err != nil {
		return err
	}
	return f.launchErr
}

func (f *workloadApprovalFixture) ReadDeliveryMaterial(_ context.Context, query kubeobserve.ProfileIdentityQuery, configMap string) (kubeobserve.DeliveryMaterial, error) {
	f.materialQuery, f.materialConfigMap = query, configMap
	return f.material, f.materialErr
}

func (f *workloadApprovalFixture) checkGrant(_ context.Context, grant DatabaseWorkloadGrant) (bool, time.Time, error) {
	f.checked = &grant
	if f.onGrant != nil {
		f.onGrant()
	}
	return f.grantAllowed, f.grantExpiry, f.grantErr
}

func testApprovalDigest(character string) string {
	return "sha256:" + strings.Repeat(character, 64)
}

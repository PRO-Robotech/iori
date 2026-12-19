// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const workloadProjectionJobUID = "5109bf52-d02b-4af5-be60-bf6cefe901b1"
const differentProjectionJobUID = "5109bf52-d02b-4af5-be60-bf6cefe901b2"

func TestWorkloadProjectionReconfirmsTheSealedJobAndACL(t *testing.T) {
	fixture := newWorkloadProjectionFixture(t)
	got, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query)
	value := vaultgrant.AppliedProjection{Revision: "5", Digest: fixture.journal.revision.Digest}
	want := workloadfederation.WorkloadProjection{Query: fixture.query, Expected: value, Applied: value}
	if err != nil || got == nil || *got != want {
		t.Fatalf("confirmed projection = %+v, error = %v", got, err)
	}
	if want := []string{"plan", "material", "run", "iam", "journal", "native", "journal", "plan", "material", "iam", "run", "journal"}; !slices.Equal(fixture.steps, want) {
		t.Fatalf("observations = %v, want %v", fixture.steps, want)
	}
	wantRun := fixture.delivery.Run
	wantRun.JobUID = workloadProjectionJobUID
	if len(fixture.runs) != 2 || fixture.runs[0] != wantRun || fixture.runs[1] != wantRun {
		t.Fatalf("active Job observations = %+v, want two observations of %+v", fixture.runs, wantRun)
	}
	if len(fixture.requests) != 2 || fixture.requests[0].AttemptID == fixture.requests[1].AttemptID {
		t.Fatalf("IAM authority received %d queries with no independent challenges", len(fixture.requests))
	}
	for _, request := range fixture.requests {
		if !jwsv1.ValidJTI(request.AttemptID) {
			t.Fatal("runtime binding check had an invalid challenge")
		}
		request.AttemptID = ""
		expected := vaultgrant.RuntimeBindingRequest{InstallationID: fixture.reader.slot.key.InstallationID,
			VaultProfileDigest: fixture.reader.slot.key.ProfileDigest, Scope: fixture.query.Scope,
			SubjectID: "service_account:workload-sa", ClientID: fixture.query.ClientID,
			Bindings: []RuntimeBinding{{Kind: "config", ResourceID: "icf-00000000000000000", Version: "2",
				Key: "mode", Path: secondRulePath, PhysicalVersion: "1"}}}
		if !reflect.DeepEqual(request, expected) {
			t.Fatalf("runtime binding authority received %+v, want %+v", request, expected)
		}
	}
}

func TestWorkloadProjectionDeniesMismatchedSealedOrLiveJob(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*workloadProjectionFixture)
		want []string
	}{
		{name: "internally consistent foreign run", edit: func(f *workloadProjectionFixture) {
			other := f.delivery.Run.Key
			other.RunKey = "foreign"
			f.query.Job.RunKey, f.query.Job.Name = other.RunKey, jobledger.JobName(other)
		}, want: []string{"plan", "material"}},
		{name: "changed sealed Job template", edit: func(f *workloadProjectionFixture) {
			f.query.Job.ChangeDigest = journalTestDigest("e")
		}, want: []string{"plan", "material"}},
		{name: "wrong native Job UID under a valid commitment", edit: func(f *workloadProjectionFixture) {
			f.query.Job.UID = differentProjectionJobUID
		}, want: []string{"plan", "material", "run"}},
		{name: "Job replaced during the read", edit: func(f *workloadProjectionFixture) {
			f.native.afterRead = func() {
				f.steps = append(f.steps, "native")
				f.liveUID = differentProjectionJobUID
			}
		}, want: []string{"plan", "material", "run", "iam", "journal", "native", "journal", "plan", "material", "iam", "run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadProjectionFixture(t)
			tc.edit(fixture)
			fixture.bindJobFenceDigest(t)
			got, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query)
			if got != nil || err != nil || !slices.Equal(fixture.steps, tc.want) {
				t.Fatalf("denied Job returned %+v, %v, observations %v", got, err, fixture.steps)
			}
		})
	}
}

func TestWorkloadProjectionRefusesUnverifiedPhysicalBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*effectreadback.WorkloadPlan)
	}{
		{name: "logical version differs from path", edit: func(plan *effectreadback.WorkloadPlan) { plan.Bindings[0].Version = "3" }},
		{name: "foreign account in physical path", edit: func(plan *effectreadback.WorkloadPlan) {
			plan.Render[0].VaultDataPath = strings.Replace(secondRulePath, "acc-b", "acc-a", 1)
		}},
		{name: "physical version reused logical version", edit: func(plan *effectreadback.WorkloadPlan) { plan.Render[0].VaultKVVersion = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadProjectionFixture(t)
			tc.edit(fixture.delivery.Profile)
			got, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query)
			if got != nil || !errors.Is(err, ErrProjectionUnavailable) || !slices.Equal(fixture.steps, []string{"plan"}) {
				t.Fatalf("contradictory binding returned %+v, %v, observations %v", got, err, fixture.steps)
			}
		})
	}
}

func TestWorkloadProjectionDistinguishesIAMRevocationFromUnconfirmedACL(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *workloadProjectionFixture)
		err  error
		want []string
	}{
		{name: "revoked on final IAM check", edit: func(_ *testing.T, f *workloadProjectionFixture) { f.denyIAMRead = 2 },
			want: []string{"plan", "material", "run", "iam", "journal", "native", "journal", "plan", "material", "iam"}},
		{name: "durable projection update pending", edit: func(_ *testing.T, f *workloadProjectionFixture) { f.journal.pending = true }, err: ErrProjectionNotReady,
			want: []string{"plan", "material", "run", "iam", "journal"}},
		{name: "native ACL missing", edit: func(_ *testing.T, f *workloadProjectionFixture) { f.native.policy = "" }, err: ErrProjectionNotReady,
			want: []string{"plan", "material", "run", "iam", "journal", "native"}},
		{name: "confirmed ACL lacks the required binding", edit: func(t *testing.T, f *workloadProjectionFixture) { f.applyRules(t, nil) }, err: ErrProjectionNotReady,
			want: []string{"plan", "material", "run", "iam", "journal", "native"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newWorkloadProjectionFixture(t)
			tc.edit(t, fixture)
			got, err := fixture.reader.ReadWorkloadProjection(t.Context(), fixture.query)
			if got != nil || !errors.Is(err, tc.err) || !slices.Equal(fixture.steps, tc.want) {
				t.Fatalf("rejected projection returned %+v, %v, observations %v", got, err, fixture.steps)
			}
		})
	}
}

func TestWorkloadDatabaseProjectionRequiresCurrentOwnerMapping(t *testing.T) {
	const dbMount = "provider/credentials"
	const dbPath = dbMount + "/data/postgres/reader"
	for _, tc := range []struct {
		name       string
		change     func(*referencemeta.DatabaseWorkloadBinding) bool
		wantProof  bool
		wantErr    error
		ownerReads int
	}{
		{name: "current ACL and matching mapping", wantProof: true, ownerReads: 2},
		{name: "access revoked", change: func(*referencemeta.DatabaseWorkloadBinding) bool { return false }, ownerReads: 2},
		{name: "physical version changed", change: func(f *referencemeta.DatabaseWorkloadBinding) bool { f.Reference.Version = "18"; return true }, ownerReads: 2},
		{name: "mount replaced", change: func(f *referencemeta.DatabaseWorkloadBinding) bool {
			f.Enrollment.MountAccessor = "kv_replaced"
			return true
		},
			wantErr: ErrProjectionUnavailable, ownerReads: 2},
		{name: "source epoch changed", change: func(f *referencemeta.DatabaseWorkloadBinding) bool { f.SourceRevision = "3"; return true },
			wantErr: ErrProjectionUnavailable, ownerReads: 2},
		{name: "different Vault namespace", change: func(f *referencemeta.DatabaseWorkloadBinding) bool { f.Vault.Namespace = "other"; return true },
			wantErr: ErrProjectionUnavailable, ownerReads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkloadProjectionFixture(t)
			slot := f.reader.slot
			slot.config.DatabaseMounts = []string{dbMount}
			f.reader.applied.config.DatabaseMounts = []string{dbMount}
			plan := f.delivery.Profile
			plan.Bindings = append(plan.Bindings, statusevidence.Binding{Kind: "database", ID: "postgres", Version: "v2", Slot: "DB_DSN"})
			plan.Render = append(plan.Render, effectreadback.WorkloadRenderBinding{Slot: "DB_DSN", EnvName: "DB_DSN",
				VaultDataPath: dbPath, VaultKVVersion: 17, Key: "dsn", FileName: "dsn.json"})
			wantSelector := referencemeta.DatabaseWorkloadSelector{Slot: "DB_DSN", SourceID: "postgres", Version: "v2", Key: "dsn"}
			endpoint := slot.config.Endpoint
			endpoint.KVMount, endpoint.Namespace = dbMount, testDatabaseNamespace(f.query.Scope)
			enrolled := referencemeta.DatabaseWorkloadBinding{Selector: wantSelector, Vault: endpoint, Enrollment: testDatabaseEnrollment(),
				Reference: workloaddelivery.Reference{Path: dbPath, Version: "17"}, SourceRevision: "2", SourceDigest: journalTestDigest("c")}
			digest, err := enrolled.BindingDigest()
			if err != nil {
				t.Fatal(err)
			}
			plan.Render[len(plan.Render)-1].DatabaseBindingDigest = digest
			calls := 0
			slot.database = databaseBindingFunc(func(_ context.Context, q referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, error) {
				calls++
				if q.Scope != f.query.Scope || q.ServiceAccountID != f.query.ServiceAccountID || q.ClientID != f.query.ClientID ||
					!slices.Equal(q.Selectors, []referencemeta.DatabaseWorkloadSelector{wantSelector}) {
					t.Fatalf("database lookup escaped the workload and selectors: %+v", q)
				}
				fact := enrolled
				if calls == 2 && tc.change != nil && !tc.change(&fact) {
					return nil, nil
				}
				return []referencemeta.DatabaseWorkloadBinding{fact}, nil
			})
			f.applyRules(t, []vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "read"}})
			got, err := f.reader.ReadWorkloadProjection(t.Context(), f.query)
			if (got != nil) != tc.wantProof || !errors.Is(err, tc.wantErr) || calls != tc.ownerReads || len(f.requests) != calls {
				t.Fatalf("proof=%v, err=%v, database calls=%d, IAM calls=%d", got, err, calls, len(f.requests))
			}
			for _, request := range f.requests {
				if len(request.Bindings) != 1 || request.Bindings[0].Kind != "config" {
					t.Fatalf("Iori IAM request included an external database: %+v", request.Bindings)
				}
			}
		})
	}
}

type databaseBindingFunc func(context.Context, referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, error)

func (f databaseBindingFunc) ReadWorkloadBindings(ctx context.Context, q referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, error) {
	return f(ctx, q)
}

type workloadProjectionFixture struct {
	reader      *WorkloadReader
	query       workloadfederation.WorkloadProjectionQuery
	delivery    jobplatform.ProtectedJobDelivery
	journal     *reconcileTestJournal
	native      *reconcileTestVault
	liveUID     string
	denyIAMRead int
	steps       []string
	runs        []jobledger.ActiveRunQuery
	requests    []vaultgrant.RuntimeBindingRequest
}

func newWorkloadProjectionFixture(t *testing.T) *workloadProjectionFixture {
	t.Helper()
	config := Config{InstallationID: "installation", ProfileDigest: journalTestDigest("5"),
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "secret/iori", Namespace: "tenant", AuthMode: vaultkv.AuthProtectedOAuth}}
	address := store.Address{AccountID: "acc-b", ProjectID: "proj", ApplicationID: "iap-00000000000000000", EnvironmentID: "ien-00000000000000000"}
	pin := WorkloadSlotConfig{Address: address, OwnerID: "job-owner", TargetID: "jobs-a", ControllerID: "controller-a",
		ComponentID: "worker", ClusterID: "cluster-a", ProfileID: "profile-11", ProfileDigest: journalTestDigest("6"),
		ServiceAccountID: "workload-sa", ClientID: "vault-client", VaultAudience: "urn:vault:workload", FederationAudience: "https://kaname.test",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4"}
	key := jobledger.Key{InstallationID: config.InstallationID, Address: address, RunKey: "run-a", ComponentID: pin.ComponentID}
	target := store.FenceTarget{Kind: "jobs", TargetID: pin.TargetID}
	_, protected, ok := store.CanonicalFenceTargets([]store.FenceTarget{target})
	if !ok {
		t.Fatal("invalid test target inventory")
	}
	placement := statusevidence.Scope{Address: address, AssignmentGeneration: 7, SpecRevision: 11, ProtectedTargetsDigest: protected}
	plan := &effectreadback.WorkloadPlan{Scope: placement, Target: target, ComponentID: pin.ComponentID, ClusterID: pin.ClusterID,
		NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest,
		VaultAudience: pin.VaultAudience, ACLDigest: journalTestDigest("7"), LaunchPlanDigest: journalTestDigest("8"),
		Bindings: []statusevidence.Binding{{Kind: "config", ID: "icf-00000000000000000", Version: "2", Slot: "MODE"}},
		Render:   []effectreadback.WorkloadRenderBinding{{Slot: "MODE", EnvName: "MODE", VaultDataPath: secondRulePath, VaultKVVersion: 1, Key: "mode", FileName: "mode.json"}},
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "test-delivery", MaterialDigest: journalTestDigest("9"),
			SubjectTokenAudience: "urn:iori:subject:11", FederationTokenAudience: pin.FederationAudience}}
	run := jobledger.ActiveRunQuery{Key: key, DefinitionDigest: journalTestDigest("a"), ChangeDigest: journalTestDigest("b"),
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: config.InstallationID, Address: address, OwnerID: pin.OwnerID, TargetID: pin.TargetID},
			Pair: jobledger.Pair{Generation: 7, Revision: 11, TargetsDigest: protected}, Open: true, ControllerID: pin.ControllerID},
		Slot: jobledger.Slot{ClusterID: pin.ClusterID, Namespace: address.AccountID, NamespaceUID: pin.NamespaceUID, Name: jobledger.JobName(key)}}
	query := workloadfederation.WorkloadProjectionQuery{Vault: config.Endpoint, FenceTargetID: pin.TargetID, ProtectedTargetsDigest: protected,
		MaterialDigest: plan.DirectDelivery.MaterialDigest, ACLDigest: plan.ACLDigest,
		VaultAudience: pin.VaultAudience, ServiceAccountID: pin.ServiceAccountID, ClientID: pin.ClientID,
		Scope: workloaddelivery.Scope{InstallationID: config.InstallationID, ClusterID: pin.ClusterID, AccountID: address.AccountID,
			ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: pin.ComponentID,
			NamespaceUID: pin.NamespaceUID, ServiceAccountUID: pin.ServiceAccountUID, ProfileID: pin.ProfileID, ProfileDigest: pin.ProfileDigest,
			LaunchPlanDigest: plan.LaunchPlanDigest, VaultNamespace: config.Endpoint.Namespace, AssignmentGeneration: "7", Revision: "11"},
		Job: workloadgrant.JobProvenance{OwnerID: pin.OwnerID, TargetID: pin.TargetID, ControllerID: pin.ControllerID,
			RunKey: key.RunKey, Name: run.Slot.Name, UID: workloadProjectionJobUID, DefinitionDigest: run.DefinitionDigest, ChangeDigest: run.ChangeDigest}}
	fixture := &workloadProjectionFixture{query: query, delivery: jobplatform.ProtectedJobDelivery{Run: run, Profile: plan},
		journal: &reconcileTestJournal{}, native: &reconcileTestVault{}, liveUID: workloadProjectionJobUID}
	fixture.bindJobFenceDigest(t)
	slot, err := NewJobWorkloadSlot(config, pin, fixture, fixture, fixture, func(_ context.Context, selected *effectreadback.WorkloadPlan) (bool, error) {
		fixture.steps = append(fixture.steps, "material")
		return selected == plan, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture.native.subject = VaultSubject{EntityID: projectionEntity, EffectivePolicies: []string{PolicyName(slot.key)}}
	fixture.native.afterRead = func() { fixture.steps = append(fixture.steps, "native") }
	applied, err := NewReader(config, workloadProjectionFixtureJournal{fixture}, fixture.native)
	if err != nil {
		t.Fatal(err)
	}
	fixture.reader, err = NewWorkloadReader(slot, applied)
	if err != nil {
		t.Fatal(err)
	}
	fixture.applyRules(t, []vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "read"}})
	return fixture
}

func (f *workloadProjectionFixture) bindJobFenceDigest(t *testing.T) {
	t.Helper()
	digest, ok := workloadfederation.WorkloadJobFenceDigest(f.query)
	if !ok {
		t.Fatal("invalid Job query fixture")
	}
	f.query.FenceInventoryDigest = digest
}

func (f *workloadProjectionFixture) applyRules(t *testing.T, rules []vaultgrant.ACLProfile) {
	t.Helper()
	slot := f.reader.slot
	compiled, ok := compileProjection(Desired{Key: slot.key, EntityID: projectionEntity, Rules: rules},
		slot.config.Endpoint.KVMount, slot.config.DatabaseMounts...)
	if !ok {
		t.Fatal("invalid installed ACL fixture")
	}
	f.journal.revision = Revision{Number: 5, Digest: compiled.digest}
	f.native.policy = compiled.policy
}

func (f *workloadProjectionFixture) ReadCurrentJobDelivery(context.Context) (*jobplatform.ProtectedJobDelivery, error) {
	f.steps = append(f.steps, "plan")
	return &f.delivery, nil
}

func (f *workloadProjectionFixture) ObserveActiveRun(_ context.Context, query jobledger.ActiveRunQuery) error {
	f.steps = append(f.steps, "run")
	f.runs = append(f.runs, query)
	want := f.delivery.Run
	want.JobUID = f.liveUID
	if query != want {
		return jobledger.ErrDenied
	}
	return nil
}

func (f *workloadProjectionFixture) AuthorizeRuntimeBindings(_ context.Context, request vaultgrant.RuntimeBindingRequest) (bool, error) {
	f.steps = append(f.steps, "iam")
	f.requests = append(f.requests, request)
	return len(f.requests) != f.denyIAMRead, nil
}

type workloadProjectionFixtureJournal struct{ fixture *workloadProjectionFixture }

func (j workloadProjectionFixtureJournal) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	j.fixture.steps = append(j.fixture.steps, "journal")
	return j.fixture.journal.ReadApplied(ctx, key)
}

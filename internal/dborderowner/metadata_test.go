// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type declarationDecision func(context.Context, referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error)

func (f declarationDecision) CheckDatabaseDeclarations(ctx context.Context, request referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	return f(ctx, request)
}

func metadataFixture() (*MetadataAuthority, Publication) {
	scope := Scope{InstallationID: "test", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000000", EnvironmentID: "ien-00000000000000000"}}
	vault := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth}
	fact := Publication{Key: Key{Scope: scope, RequestID: "notes-db"}, Vault: vault,
		Binding: Binding{SourceID: "db-source", LogicalVersion: "initial",
			Reference: workloaddelivery.Reference{Path: "database/data/test/db-source", Version: "1"}},
		SourceRevision: "1", SourceDigest: "sha256:" + strings.Repeat("a", 64)}
	return &MetadataAuthority{scope: scope, vault: vault, observe: func(_ context.Context, pub Publication) (DatabaseBindingObservation, error) {
		return liveMetadata(pub), nil
	}}, fact
}

func liveMetadata(pub Publication) DatabaseBindingObservation {
	now := time.Now().UTC()
	return DatabaseBindingObservation{Vault: pub.Vault, Reference: pub.Binding.Reference,
		Fields: []string{"ca", "dsn"}, MeasuredAt: now, ExpiresAt: now.Add(time.Second)}
}

func fixtureOpenBaoEnrollment() databaseidentity.OpenBaoEnrollment {
	return databaseidentity.OpenBaoEnrollment{Generation: fixtureFenceGeneration, NamespaceID: "testns", MountAccessor: fixtureFenceMountAccessor}
}

func TestDatabaseMetadataChecksDeclarationBeforeReadingExactVersion(t *testing.T) {
	a, fact := metadataFixture()
	request := referencemeta.DatabaseDeclarationCheck{InstallationID: a.scope.InstallationID,
		Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
		Actor: referencemeta.DatabaseDeclarationActor{SubjectID: "user:actor", ExpiresAt: time.Now().Add(time.Minute)}}
	base := service.BindingQuery{Address: a.scope.Address, Kind: "database", SourceID: fact.Binding.SourceID, Version: fact.Binding.LogicalVersion}
	for _, key := range []string{"dsn", "ca", "password", "denied"} {
		q := base
		q.Key = key
		request.Queries = append(request.Queries, q)
	}
	checks, reads, observations := 0, 0, 0
	a.declaration = declarationDecision(func(_ context.Context, got referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
		checks++
		if !reflect.DeepEqual(got, request) {
			t.Fatal("the original actor or selector batch changed")
		}
		results := make([]service.BindingResult, len(got.Queries))
		for i, query := range got.Queries {
			results[i] = service.BindingResult{Query: query, Available: query.Key != "denied"}
		}
		return results, nil
	})
	a.find = func(_ context.Context, scope Scope, source, version string) (Publication, error) {
		reads++
		if checks != 1 || scope != a.scope || source != fact.Binding.SourceID || version != fact.Binding.LogicalVersion {
			t.Fatal("the registry was read outside an authorized exact logical version")
		}
		return fact, nil
	}
	a.observe = func(_ context.Context, pub Publication) (DatabaseBindingObservation, error) {
		observations++
		if pub != fact {
			t.Fatal("live lookup was outside the exact published occurrence")
		}
		return liveMetadata(pub), nil
	}
	got, err := a.CheckDatabaseDeclarations(t.Context(), request)
	if err != nil || len(got) != 4 || !got[0].Available || !got[1].Available || got[2].Available || got[3].Available || reads != 1 || observations != 1 {
		t.Fatalf("declaration result or request-scoped deduplication is wrong: %v %v reads=%d observations=%d", got, err, reads, observations)
	}
	request.Queries[0].Address.EnvironmentID = "different"
	got, err = a.CheckDatabaseDeclarations(t.Context(), request)
	if err != nil || checks != 1 || reads != 1 || slices.ContainsFunc(got, func(result service.BindingResult) bool { return result.Available }) {
		t.Fatal("a foreign declaration reached the policy or the registry")
	}
}

func TestDatabaseMetadataRequiresCompleteCurrentWorkloadApproval(t *testing.T) {
	for _, tc := range []struct {
		name       string
		preparing  bool
		change     func(*DatabaseWorkloadApproval)
		changeLive func(*DatabaseBindingObservation)
		want       int
		wantErr    bool
		reads      int
		observed   int
	}{
		{name: "complete exact approval", want: 2, reads: 1, observed: 1},
		{name: "preparation resolves the exact published version", preparing: true, want: 2, reads: 1, observed: 1},
		{name: "preparation requires explicit approval", preparing: true, change: func(p *DatabaseWorkloadApproval) {
			p.PrepareSpecDigest = ""
		}, wantErr: true},
		{name: "preparation rejects an injected physical reference", preparing: true, change: func(p *DatabaseWorkloadApproval) {
			p.Slots[0].Reference = workloaddelivery.Reference{Path: "db/data/another-binding", Version: "1"}
		}, wantErr: true},
		{name: "denied", change: func(p *DatabaseWorkloadApproval) { p.Slots = nil }},
		{name: "only one slot", change: func(p *DatabaseWorkloadApproval) { p.Slots = p.Slots[:1] }, wantErr: true},
		{name: "foreign peer identity in approval", change: func(p *DatabaseWorkloadApproval) { p.ClientID = "different" }, wantErr: true},
		{name: "different launch digest", change: func(p *DatabaseWorkloadApproval) { p.Scope.LaunchPlanDigest = "sha256:" + strings.Repeat("b", 64) }, wantErr: true},
		{name: "previous assignment", change: func(p *DatabaseWorkloadApproval) { p.Scope.AssignmentGeneration = "1" }, wantErr: true},
		{name: "outdated observation", change: func(p *DatabaseWorkloadApproval) { p.MeasuredAt = p.MeasuredAt.Add(-time.Minute) }, wantErr: true},
		{name: "expired approval", change: func(p *DatabaseWorkloadApproval) { p.ExpiresAt = p.MeasuredAt }, wantErr: true},
		{name: "different physical version", change: func(p *DatabaseWorkloadApproval) { p.Slots[1].Reference.Version = "2" }, reads: 1},
		{name: "duplicate slot", change: func(p *DatabaseWorkloadApproval) { p.Slots[1] = p.Slots[0] }, wantErr: true},
		{name: "deleted physical record", changeLive: func(p *DatabaseBindingObservation) { p.Fields = nil }, reads: 1, observed: 1},
		{name: "wrong physical record observed", changeLive: func(p *DatabaseBindingObservation) { p.Reference.Version = "2" }, reads: 1, observed: 1, wantErr: true},
		{name: "expired live metadata", changeLive: func(p *DatabaseBindingObservation) { p.ExpiresAt = p.MeasuredAt }, reads: 1, observed: 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, fact := metadataFixture()
			scope := workloaddelivery.Scope{InstallationID: a.scope.InstallationID, AccountID: a.scope.Address.AccountID,
				ProjectID: a.scope.Address.ProjectID, ApplicationID: a.scope.Address.ApplicationID,
				EnvironmentID: a.scope.Address.EnvironmentID, VaultNamespace: a.vault.Namespace,
				ClusterID: "cluster-a", ComponentID: "worker", ProfileID: "profile",
				NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4",
				ProfileDigest:        "sha256:" + strings.Repeat("b", 64),
				AssignmentGeneration: "2", Revision: "3", LaunchPlanDigest: "sha256:" + strings.Repeat("a", 64)}
			query := referencemeta.DatabaseWorkloadQuery{Scope: scope, ServiceAccountID: "app", ClientID: "launcher"}
			role := referencemeta.DatabaseVerifierRole
			reference := fact.Binding.Reference
			if tc.preparing {
				query.Scope.LaunchPlanDigest = ""
				query.PrepareSpecDigest = "sha256:" + strings.Repeat("c", 64)
				role = referencemeta.DatabaseProvisionerRole
				reference = workloaddelivery.Reference{}
			}
			for _, key := range []string{"dsn", "ca"} {
				query.Selectors = append(query.Selectors, referencemeta.DatabaseWorkloadSelector{
					Slot: strings.ToUpper(key), SourceID: fact.Binding.SourceID, Version: fact.Binding.LogicalVersion, Key: key})
			}
			request := referencemeta.DatabaseWorkloadCheck{Query: query, Peer: referencemeta.DatabaseOwnerPeer{Role: role}}
			a.workload = func(_ context.Context, check referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
				if !reflect.DeepEqual(check, request) {
					t.Fatal("the workload identity or slot batch changed")
				}
				now := time.Now().UTC()
				approval := DatabaseWorkloadApproval{Scope: query.Scope, ServiceAccountID: query.ServiceAccountID, ClientID: query.ClientID,
					PrepareSpecDigest: query.PrepareSpecDigest, MeasuredAt: now, ExpiresAt: now.Add(time.Second),
					Vault: fact.Vault, Slots: []ApprovedDatabaseSlot{
						{Selector: query.Selectors[1], Reference: reference},
						{Selector: query.Selectors[0], Reference: reference},
					}}
				if tc.change != nil {
					tc.change(&approval)
				}
				return approval, nil
			}
			reads, observed := 0, 0
			a.find = func(_ context.Context, scope Scope, source, version string) (Publication, error) {
				reads++
				if scope != a.scope || source != fact.Binding.SourceID || version != fact.Binding.LogicalVersion {
					t.Fatal("registry read used a different logical version")
				}
				return fact, nil
			}
			a.observe = func(_ context.Context, pub Publication) (DatabaseBindingObservation, error) {
				observed++
				observation := liveMetadata(pub)
				if tc.changeLive != nil {
					tc.changeLive(&observation)
				}
				return observation, nil
			}
			got, err := a.ReadApprovedDatabaseBindings(t.Context(), request)
			if len(got.Bindings) != tc.want || reads != tc.reads || observed != tc.observed || errors.Is(err, ErrUnavailable) != tc.wantErr || (!tc.wantErr && err != nil) {
				t.Fatalf("unexpected bounded workload result: %v %v reads=%d observations=%d", got, err, reads, observed)
			}
			for i, binding := range got.Bindings {
				if binding.Selector != query.Selectors[i] || binding.Vault != fact.Vault || binding.Reference != fact.Binding.Reference ||
					binding.SourceRevision != fact.SourceRevision || binding.SourceDigest != fact.SourceDigest {
					t.Fatalf("unexpected binding at index %d", i)
				}
			}
		})
	}
}

func TestScopedDatabaseMetadataRequiresPublishedAndCurrentEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name            string
		editPublication func(*Publication)
		editObservation func(*DatabaseBindingObservation)
		editSlot        func(*ApprovedDatabaseSlot)
		physicalQuery   bool
		preparing       bool
		wantDenied      bool
	}{
		{name: "preparation returns the binding witness", preparing: true},
		{name: "verification returns the binding witness for the sealed plan"},
		{name: "logical query must not use physical namespace", physicalQuery: true, wantDenied: true},
		{name: "historical publication", editPublication: func(p *Publication) { p.Enrollment = databaseidentity.OpenBaoEnrollment{} }, wantDenied: true},
		{name: "stale source digest", editPublication: func(p *Publication) { p.Enrollment.NamespaceID = "replacement" }, wantDenied: true},
		{name: "missing live enrollment", editObservation: func(o *DatabaseBindingObservation) { o.Enrollment = databaseidentity.OpenBaoEnrollment{} }, wantDenied: true},
		{name: "changed live generation", editObservation: func(o *DatabaseBindingObservation) { o.Enrollment.Generation = effectTestUID(140) }, wantDenied: true},
		{name: "re-created namespace", editObservation: func(o *DatabaseBindingObservation) { o.Enrollment.NamespaceID = "replacement" }, wantDenied: true},
		{name: "re-created mount", editObservation: func(o *DatabaseBindingObservation) { o.Enrollment.MountAccessor = "kv_replacement" }, wantDenied: true},
		{name: "missing approved binding digest", editSlot: func(slot *ApprovedDatabaseSlot) { slot.DatabaseBindingDigest = "" }, wantDenied: true},
		{name: "changed approved binding digest", editSlot: func(slot *ApprovedDatabaseSlot) { slot.DatabaseBindingDigest = digest([]byte("foreign witness")) }, wantDenied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy, publication := metadataFixture()
			primary := legacy.vault
			physical := primary
			physical.Namespace = legacy.scope.openBaoNamespace()
			publication.Vault = physical
			publication.Enrollment = fixtureOpenBaoEnrollment()
			sourceDigest, err := publication.sourceDigest()
			if err != nil {
				t.Fatal(err)
			}
			publication.SourceDigest = sourceDigest
			address := legacy.scope.Address
			scope := workloaddelivery.Scope{InstallationID: legacy.scope.InstallationID, AccountID: address.AccountID, ProjectID: address.ProjectID,
				ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, VaultNamespace: primary.Namespace,
				ClusterID: "cluster-a", ComponentID: "worker", ProfileID: "profile", NamespaceUID: effectTestUID(100),
				ServiceAccountUID: effectTestUID(101), ProfileDigest: digest([]byte("profile")), AssignmentGeneration: "2", Revision: "3",
				LaunchPlanDigest: digest([]byte("launch"))}
			selector := referencemeta.DatabaseWorkloadSelector{Slot: "DSN", SourceID: publication.Binding.SourceID, Version: publication.Binding.LogicalVersion, Key: "dsn"}
			expected := referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: publication.Vault, Reference: publication.Binding.Reference,
				SourceRevision: publication.SourceRevision, SourceDigest: sourceDigest, Enrollment: publication.Enrollment}
			bindingDigest, err := expected.BindingDigest()
			if err != nil {
				t.Fatal(err)
			}
			slot := ApprovedDatabaseSlot{Selector: selector, Reference: expected.Reference, DatabaseBindingDigest: bindingDigest}
			request := referencemeta.DatabaseWorkloadCheck{Peer: referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseVerifierRole},
				Query: referencemeta.DatabaseWorkloadQuery{Scope: scope, ServiceAccountID: "app", ClientID: "launcher",
					Selectors: []referencemeta.DatabaseWorkloadSelector{selector}}}
			if tc.preparing {
				request.Peer.Role = referencemeta.DatabaseProvisionerRole
				request.Query.Scope.LaunchPlanDigest = ""
				request.Query.PrepareSpecDigest = digest([]byte("preparing"))
				slot = ApprovedDatabaseSlot{Selector: selector}
			}
			if tc.physicalQuery {
				request.Query.Scope.VaultNamespace = physical.Namespace
			}
			if tc.editPublication != nil {
				tc.editPublication(&publication)
			}
			if tc.editSlot != nil {
				tc.editSlot(&slot)
			}
			approve := func(_ context.Context, check referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
				if tc.physicalQuery {
					t.Fatal("physical endpoint reached workload authorization")
				}
				now := time.Now().UTC()
				q := check.Query
				return DatabaseWorkloadApproval{Scope: q.Scope, ServiceAccountID: q.ServiceAccountID, ClientID: q.ClientID,
					PrepareSpecDigest: q.PrepareSpecDigest, Vault: physical, MeasuredAt: now, ExpiresAt: now.Add(time.Second),
					Slots: []ApprovedDatabaseSlot{slot}}, nil
			}
			observe := func(_ context.Context, p Publication) (DatabaseBindingObservation, error) {
				o := liveMetadata(p)
				o.Enrollment = fixtureOpenBaoEnrollment()
				if tc.editObservation != nil {
					tc.editObservation(&o)
				}
				return o, nil
			}
			reader := &MetadataReader{store: &Store{config: Config{Scope: legacy.scope, Vault: physical, EnvironmentScoped: true}}}
			if _, err := reader.Metadata(nil, approve, observe); !errors.Is(err, ErrInvalid) {
				t.Fatal("opted-in registry accepted a legacy authority", err)
			}
			a, err := reader.Metadata(nil, approve, observe, MetadataOptions{EnvironmentScoped: true, PrimaryVault: primary})
			if err != nil {
				t.Fatal(err)
			}
			a.find = func(context.Context, Scope, string, string) (Publication, error) { return publication, nil }
			got, err := a.ReadApprovedDatabaseBindings(t.Context(), request)
			if tc.wantDenied {
				if got.Bindings != nil || !tc.physicalQuery && !errors.Is(err, ErrUnavailable) {
					t.Fatalf("used inconsistent or absent enrollment: %+v, %v", got.Bindings, err)
				}
				return
			}
			if err != nil || !slices.Equal(got.Bindings, []referencemeta.DatabaseWorkloadBinding{expected}) {
				t.Fatalf("lost the durable live binding: %+v, %v", got.Bindings, err)
			}
		})
	}
}

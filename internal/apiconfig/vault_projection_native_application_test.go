// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

const (
	proofApplicationSubject = "service_account:sva00000000000000001"
	proofRetiredClient      = "soc00000000000000001"
	proofApplicationClient  = "soc00000000000000002"
)

type nativeApplicationProofFixture struct {
	scope               vaultgrant.NativeWorkloadApplication
	candidates          vaultgrant.NativeWorkloadPage
	history             map[string]vaultgrant.NativeWorkloadKeyPage
	catalogCalls        int
	historyCalls        []string
	onMembershipRecheck func(*vaultgrant.NativeWorkloadPage)
}

func newNativeApplicationProofFixture() *nativeApplicationProofFixture {
	app := vaultgrant.NativeWorkloadApplication{AccountID: "account", ProjectID: "project", ApplicationID: "application"}
	first := vaultgrant.NativeWorkloadCandidate{Identity: vaultgrant.RuntimeBindingIdentity{
		ClusterID: "cluster", AccountID: app.AccountID, ProjectID: app.ProjectID, ApplicationID: app.ApplicationID,
		EnvironmentID: "env-a", SubjectID: proofApplicationSubject, ClientID: proofApplicationClient,
	}}
	second := first
	second.Identity.EnvironmentID = "env-b"
	current := vaultgrant.NativeWorkloadKey{
		AccountID: app.AccountID, ProjectID: app.ProjectID, ApplicationID: app.ApplicationID, SubjectID: proofApplicationSubject,
		ClientID: proofApplicationClient, SelectedClientID: proofApplicationClient, Generation: 2,
	}
	retired := current
	retired.ClientID, retired.Generation, retired.Retired = proofRetiredClient, 1, true
	return &nativeApplicationProofFixture{
		scope:      app,
		candidates: vaultgrant.NativeWorkloadPage{Candidates: []vaultgrant.NativeWorkloadCandidate{first, second}},
		history: map[string]vaultgrant.NativeWorkloadKeyPage{
			"":                     {Entries: []vaultgrant.NativeWorkloadKey{retired}, NextClientID: proofRetiredClient},
			proofRetiredClient:     {Entries: []vaultgrant.NativeWorkloadKey{current}, NextClientID: proofApplicationClient},
			proofApplicationClient: {Entries: []vaultgrant.NativeWorkloadKey{}},
		},
	}
}

type nativeApplicationProofReader struct {
	t            *testing.T
	applications map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture
	want         vaultgrant.NativeWorkloadApplication
}

func (r nativeApplicationProofReader) ReadApplicationWorkloads(_ context.Context, app vaultgrant.NativeWorkloadApplication) (vaultgrant.NativeWorkloadPage, error) {
	r.t.Helper()
	if app != r.want {
		r.t.Fatalf("unexpected application catalog scope: %+v", app)
	}
	appData := r.applications[app]
	appData.catalogCalls++
	page := appData.candidates
	page.Candidates = slices.Clone(page.Candidates)
	if appData.catalogCalls > 1 && appData.onMembershipRecheck != nil {
		appData.onMembershipRecheck(&page)
	}
	return page, nil
}

func (r nativeApplicationProofReader) ReadApplicationWorkloadKeys(_ context.Context, app vaultgrant.NativeWorkloadApplication, after string) (vaultgrant.NativeWorkloadKeyPage, error) {
	r.t.Helper()
	if app != r.want {
		r.t.Fatalf("unexpected application key history scope: %+v", app)
	}
	appData := r.applications[app]
	appData.historyCalls = append(appData.historyCalls, after)
	page, ok := appData.history[after]
	if !ok {
		r.t.Fatalf("unexpected application key history cursor %q", after)
	}
	return page, nil
}

func TestNativeApplicationProofReadsCompleteInventoryAtConstantCost(t *testing.T) {
	for _, count := range []int{1, 7} {
		t.Run(fmt.Sprintf("%d applications", count), func(t *testing.T) {
			chosen := newNativeApplicationProofFixture()
			applications := map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture{chosen.scope: chosen}
			cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
			cfg.Vault.workloadClients = map[string]string{proofApplicationSubject: "stale"}
			cfg.Vault.retiredWorkloadClients = map[string][]string{proofApplicationSubject: {"stale"}}
			for i := 1; i < count; i++ {
				app := newNativeApplicationProofFixture()
				app.scope.ProjectID = fmt.Sprintf("unrelated-project-%d", i)
				applications[app.scope] = app
				cfg.Vault.workloadClients[fmt.Sprintf("unrelated-subject-%d", i)] = "unrelated-key"
			}
			reader := nativeApplicationProofReader{t: t, applications: applications, want: chosen.scope}
			scan, err := cfg.discoverNativeApplicationWorkloads(t.Context(), reader, chosen.scope)
			if err != nil || !slices.Equal(scan.candidates, chosen.candidates.Candidates) {
				t.Fatalf("application inventory lost an environment: %+v %v", scan.candidates, err)
			}
			if !maps.Equal(cfg.Vault.workloadClients, map[string]string{proofApplicationSubject: proofApplicationClient}) ||
				len(cfg.Vault.retiredWorkloadClients) != 1 ||
				!slices.Equal(cfg.Vault.retiredWorkloadClients[proofApplicationSubject], []string{proofRetiredClient}) {
				t.Fatalf("wrong verified clients: %+v %+v", cfg.Vault.workloadClients, cfg.Vault.retiredWorkloadClients)
			}
			key := vaultprojection.ProjectionKey{SubjectID: proofApplicationSubject}
			base := nativeDesiredReadFunc(func(_ context.Context, actual vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
				if actual != key || chosen.catalogCalls != 1 || len(chosen.historyCalls) != 3 {
					t.Fatalf("unexpected proof requests before reading desired inventory: key=%+v catalog=%d history=%v",
						actual, chosen.catalogCalls, chosen.historyCalls)
				}
				return vaultprojection.Desired{Key: key, WorkloadClientID: proofApplicationClient}, nil
			})
			desired, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base)
			if err != nil || desired.WorkloadClientID != proofApplicationClient ||
				!slices.Equal(desired.RetiredWorkloadClientIDs, []string{proofRetiredClient}) {
				t.Fatalf("wrong proof inventory: %+v %v", desired, err)
			}
			wantCursors := []string{"", proofRetiredClient, proofApplicationClient, "", proofRetiredClient, proofApplicationClient}
			if chosen.catalogCalls != 2 || !slices.Equal(chosen.historyCalls, wantCursors) {
				t.Fatalf("unexpected proof requests: catalog=%d history=%v", chosen.catalogCalls, chosen.historyCalls)
			}
			for scope, app := range applications {
				if scope != chosen.scope && (app.catalogCalls != 0 || len(app.historyCalls) != 0) {
					t.Fatalf("proof read unrelated application %+v", scope)
				}
			}
		})
	}
}

func TestNativeApplicationProofRejectsForeignOrIncompleteInventory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*nativeApplicationProofFixture)
		actors map[string]string
	}{
		{name: "foreign account", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.Candidates[1].Identity.AccountID = "foreign"
		}},
		{name: "foreign project", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.Candidates[1].Identity.ProjectID = "foreign"
		}},
		{name: "foreign application", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.Candidates[1].Identity.ApplicationID = "foreign"
		}},
		{name: "unexpected project cursor", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.NextProjectID = "next"
		}},
		{name: "sibling identity drift", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.Candidates[1].Identity.SubjectID = "service_account:sva00000000000000003"
		}},
		{name: "sibling key drift", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.Candidates[1].Identity.ClientID = proofRetiredClient
		}},
		{name: "uncertain sibling", mutate: func(f *nativeApplicationProofFixture) {
			f.candidates.UnavailableApplications = []vaultgrant.NativeWorkloadApplication{f.scope}
		}},
		{name: "foreign unavailability marker", mutate: func(f *nativeApplicationProofFixture) {
			foreign := f.scope
			foreign.AccountID = "foreign"
			f.candidates.UnavailableApplications = []vaultgrant.NativeWorkloadApplication{foreign}
		}},
		{name: "foreign history scope", mutate: func(f *nativeApplicationProofFixture) {
			f.history[""].Entries[0].ApplicationID = "foreign"
		}},
		{name: "foreign historical subject", mutate: func(f *nativeApplicationProofFixture) {
			f.history[""].Entries[0].SubjectID = "service_account:sva00000000000000003"
		}},
		{name: "missing selected enrollment", mutate: func(f *nativeApplicationProofFixture) {
			f.history[proofRetiredClient] = vaultgrant.NativeWorkloadKeyPage{Entries: []vaultgrant.NativeWorkloadKey{}}
		}},
		{name: "withdrawn enrollment", mutate: func(f *nativeApplicationProofFixture) {
			f.history[""].Entries[0].SelectedClientID = ""
			f.history[proofRetiredClient].Entries[0].SelectedClientID = ""
			f.history[proofRetiredClient].Entries[0].Retired = true
		}},
		{name: "human actor collision", actors: map[string]string{proofApplicationSubject: "human-entity"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chosen := newNativeApplicationProofFixture()
			if tc.mutate != nil {
				tc.mutate(chosen)
			}
			cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
			cfg.Vault.SubjectEntityIDs = tc.actors
			reader := nativeApplicationProofReader{
				t: t, want: chosen.scope, applications: map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture{chosen.scope: chosen},
			}
			if _, err := cfg.discoverNativeApplicationWorkloads(t.Context(), reader, chosen.scope); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) ||
				cfg.nativeKeyHistory != nil || len(cfg.Vault.workloadClients) != 0 {
				t.Fatalf("unsafe application inventory became available: %v", err)
			}
		})
	}
}

func TestNativeApplicationProofRechecksMembershipAndFullKeyHistory(t *testing.T) {
	for _, tc := range []struct {
		name       string
		subject    string
		membership func(*vaultgrant.NativeWorkloadPage)
		history    func(*nativeApplicationProofFixture)
	}{
		{name: "missing sibling", membership: func(p *vaultgrant.NativeWorkloadPage) { p.Candidates = p.Candidates[:1] }},
		{name: "foreign sibling", membership: func(p *vaultgrant.NativeWorkloadPage) { p.Candidates[1].Identity.ProjectID = "foreign" }},
		{name: "missing actor", subject: "service_account:sva00000000000000003"},
		{name: "rotated selection", history: func(f *nativeApplicationProofFixture) {
			f.history[""].Entries[0].SelectedClientID = "soc00000000000000003"
		}},
		{name: "changed final cursor", history: func(f *nativeApplicationProofFixture) {
			current := f.history[proofRetiredClient]
			current.NextClientID = ""
			f.history[proofRetiredClient] = current
		}},
		{name: "unexpected row on previously empty final page", history: func(f *nativeApplicationProofFixture) {
			row := f.history[""].Entries[0]
			row.ClientID = "soc00000000000000003"
			f.history[proofApplicationClient] = vaultgrant.NativeWorkloadKeyPage{Entries: []vaultgrant.NativeWorkloadKey{row}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chosen := newNativeApplicationProofFixture()
			chosen.onMembershipRecheck = tc.membership
			cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
			reader := nativeApplicationProofReader{
				t: t, want: chosen.scope, applications: map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture{chosen.scope: chosen},
			}
			if _, err := cfg.discoverNativeApplicationWorkloads(t.Context(), reader, chosen.scope); err != nil {
				t.Fatal(err)
			}
			key := vaultprojection.ProjectionKey{SubjectID: tc.subject}
			if key.SubjectID == "" {
				key.SubjectID = proofApplicationSubject
			}
			base := nativeDesiredReadFunc(func(_ context.Context, _ vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
				if tc.subject != "" {
					t.Fatal("desired inventory read for a subject absent from the application")
				}
				if tc.history != nil {
					tc.history(chosen)
				}
				return vaultprojection.Desired{Key: key, WorkloadClientID: proofApplicationClient}, nil
			})
			if _, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
				t.Fatalf("changed application inventory became available: %v", err)
			}
		})
	}
}

func TestNativeApplicationProofRejectsSiblingAddedDuringDesiredRead(t *testing.T) {
	chosen := newNativeApplicationProofFixture()
	cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
	reader := nativeApplicationProofReader{
		t: t, want: chosen.scope, applications: map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture{chosen.scope: chosen},
	}
	if _, err := cfg.discoverNativeApplicationWorkloads(t.Context(), reader, chosen.scope); err != nil {
		t.Fatal(err)
	}
	key := vaultprojection.ProjectionKey{SubjectID: proofApplicationSubject}
	base := nativeDesiredReadFunc(func(_ context.Context, _ vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
		sibling := chosen.candidates.Candidates[0]
		sibling.Identity.EnvironmentID = "env-c"
		chosen.candidates.Candidates = append(chosen.candidates.Candidates, sibling)
		return vaultprojection.Desired{Key: key, WorkloadClientID: proofApplicationClient}, nil
	})
	if _, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("new sibling with the same subject and key left the proof available: %v", err)
	}
	if len(chosen.candidates.Candidates) != 3 || chosen.catalogCalls != 2 {
		t.Fatalf("expected a new sibling and two catalog reads: candidates=%d catalog=%d", len(chosen.candidates.Candidates), chosen.catalogCalls)
	}
}

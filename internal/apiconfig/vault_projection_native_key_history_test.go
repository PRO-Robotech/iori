// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestProjectionWriterUsesDiscoveredClientsForFirstApplication(t *testing.T) {
	reader, apps := nativeACLWriterFixture(t, 1)
	identity := apps[0].candidates.Candidates[0].Identity
	subject, client := identity.SubjectID, identity.ClientID
	cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
	catalog := new(vaultprojection.CatalogSource)
	cfg.Vault.workloadClients = map[string]string{}
	empty, source, err := cfg.writerInventory(catalog, nil)
	if err != nil || len(empty.WorkloadClients) != 0 || source != catalog {
		t.Fatal("the empty installation must verify only the installed profile")
	}

	if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); err != nil {
		t.Fatal(err)
	}
	current, desired, err := cfg.writerInventory(catalog, nil)
	if err != nil || len(empty.WorkloadClients) != 0 || current.WorkloadClients[subject] != client ||
		desired != cfg.nativeKeyHistory || cfg.nativeKeyHistory.base != catalog {
		t.Fatal("writer omitted the newly enrolled application or its selection fence")
	}
	// Discovery can precede installation of the matching slot. Never grant
	// access based on the client record alone.
	if _, err := desired.ReadDesired(t.Context(), vaultprojection.ProjectionKey{SubjectID: subject}); err == nil {
		t.Fatal("accepted an application with no deployment slot")
	}
}

func TestNativeWorkloadKeyHistoryRechecksSelectionBeforeApplying(t *testing.T) {
	reader, apps := nativeACLWriterFixture(t, 1)
	app := apps[0]
	old := app.history[""].Entries[0]
	latest := app.history[old.ClientID].Entries[0]
	key := vaultprojection.ProjectionKey{SubjectID: latest.SubjectID}
	cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
	if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); err != nil {
		t.Fatal(err)
	}
	if cfg.Vault.workloadClients[key.SubjectID] != latest.ClientID ||
		!slices.Equal(cfg.Vault.retiredWorkloadClients[key.SubjectID], []string{old.ClientID}) {
		t.Fatalf("wrong catalog plan: %v %v", cfg.Vault.workloadClients, cfg.Vault.retiredWorkloadClients)
	}
	base := nativeDesiredReadFunc(func(_ context.Context, target vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
		return vaultprojection.Desired{Key: target, WorkloadClientID: latest.ClientID,
			Rules: []vaultgrant.ACLProfile{{Path: "example", Capability: "read"}}}, nil
	})
	desired, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base)
	if err != nil || len(desired.Rules) != 1 || !slices.Equal(desired.RetiredWorkloadClientIDs, []string{old.ClientID}) {
		t.Fatalf("unexpected policy to apply: %+v %v", desired, err)
	}
	rotatingBase := nativeDesiredReadFunc(func(ctx context.Context, target vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
		read, err := base.ReadDesired(ctx, target)
		setWriterSelection(app.history, "soc00000000000000003")
		return read, err
	})
	if _, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, rotatingBase); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("new selection did not fence the previous pass: %v", err)
	}

	// A registration can disappear while its selected enrollment still exists.
	reader.catalog[""] = vaultgrant.NativeWorkloadPage{Candidates: []vaultgrant.NativeWorkloadCandidate{}}
	if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); err != nil || len(cfg.Vault.workloadClients) != 0 {
		t.Fatalf("a current SOC without a candidate was treated as withdrawn: %v %v", cfg.Vault.workloadClients, err)
	}
	setWriterSelection(reader.history, "")
	setWriterSelection(app.history, "")
	if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); err != nil || cfg.Vault.workloadClients[key.SubjectID] != latest.ClientID {
		t.Fatalf("confirmed withdrawal did not retain the physical anchor: %v %v", cfg.Vault.workloadClients, err)
	}
	desired, err = cfg.nativeKeyHistory.readInventory(t.Context(), key, base)
	if err != nil || desired.WorkloadClientID != latest.ClientID || len(desired.Rules) != 0 ||
		!slices.Equal(desired.RetiredWorkloadClientIDs, []string{old.ClientID}) {
		t.Fatalf("wrong explicit empty policy: %+v %v", desired, err)
	}
	setWriterSelection(app.history, "soc00000000000000003")
	if _, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("renewed selection did not fence the pending withdrawal: %v", err)
	}
}

func TestNativeACLWriterKeepsGlobalDiscoveryAndRechecksOnlyEachSelectedApplication(t *testing.T) {
	for _, count := range []int{1, 7} {
		t.Run(fmt.Sprintf("%d accounts", count), func(t *testing.T) {
			reader, apps := nativeACLWriterFixture(t, count)
			cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
			scan, err := cfg.discoverNativeWorkloads(t.Context(), reader)
			if err != nil || len(scan.candidates) != 2*count || len(cfg.Vault.workloadClients) != count {
				t.Fatalf("global scan did not discover all applications and environments: %d, %v", len(scan.candidates), err)
			}
			for _, app := range apps {
				current := app.candidates.Candidates[0].Identity
				key := vaultprojection.ProjectionKey{SubjectID: current.SubjectID}
				base := nativeDesiredReadFunc(func(_ context.Context, asked vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
					if asked != key || app.catalogCalls != 1 {
						t.Fatalf("did not recheck the selected application before compiling desired state: %+v", asked)
					}
					return vaultprojection.Desired{Key: key, WorkloadClientID: current.ClientID}, nil
				})
				result, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base)
				if err != nil || result.WorkloadClientID != current.ClientID || len(result.RetiredWorkloadClientIDs) != 1 {
					t.Fatalf("wrong desired policy for scoped application: %+v %v", result, err)
				}
				old := result.RetiredWorkloadClientIDs[0]
				if !slices.Equal(app.historyCalls, []string{"", old, current.ClientID}) {
					t.Fatalf("incomplete or repeated scoped history: %v", app.historyCalls)
				}
			}
			if reader.globalCatalogCalls != count || reader.globalHistoryCalls != 2 {
				t.Fatalf("the global inventory was scanned beyond the initial pass: catalog=%d history=%d",
					reader.globalCatalogCalls, reader.globalHistoryCalls)
			}
		})
	}
}

func TestNativeACLWriterRejectsForeignAndChangedApplicationState(t *testing.T) {
	for _, tc := range []struct {
		name    string
		catalog func(*vaultgrant.NativeWorkloadPage)
		history func(*nativeApplicationProofFixture)
	}{
		{name: "registration disappears", catalog: func(page *vaultgrant.NativeWorkloadPage) {
			page.Candidates = []vaultgrant.NativeWorkloadCandidate{}
		}},
		{name: "unavailable registration", catalog: func(page *vaultgrant.NativeWorkloadPage) {
			id := page.Candidates[0].Identity
			page.UnavailableApplications = []vaultgrant.NativeWorkloadApplication{
				{AccountID: id.AccountID, ProjectID: id.ProjectID, ApplicationID: id.ApplicationID},
			}
		}},
		{name: "foreign candidate scope", catalog: func(page *vaultgrant.NativeWorkloadPage) {
			page.Candidates[0].Identity.AccountID = "foreign-account"
		}},
		{name: "new environment shares the app key", catalog: func(page *vaultgrant.NativeWorkloadPage) {
			added := page.Candidates[0]
			added.Identity.EnvironmentID = "new-environment"
			page.Candidates = append(page.Candidates, added)
		}},
		{name: "foreign key history scope", history: func(app *nativeApplicationProofFixture) {
			app.history[""].Entries[0].ProjectID = "foreign-project"
		}},
		{name: "unexpected history in final page", history: func(app *nativeApplicationProofFixture) {
			last := app.candidates.Candidates[0].Identity.ClientID
			extra := app.history[""].Entries[0]
			extra.ClientID, extra.Generation = "soc00000000000000003", 3
			app.history[last] = vaultgrant.NativeWorkloadKeyPage{Entries: []vaultgrant.NativeWorkloadKey{extra}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, apps := nativeACLWriterFixture(t, 1)
			app := apps[0]
			cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
			if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); err != nil {
				t.Fatal(err)
			}
			app.onMembershipRecheck = tc.catalog
			identity := app.candidates.Candidates[0].Identity
			key := vaultprojection.ProjectionKey{SubjectID: identity.SubjectID}
			base := nativeDesiredReadFunc(func(_ context.Context, asked vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
				if tc.history == nil {
					t.Fatal("compiled desired state after rejecting application membership")
				}
				tc.history(app)
				return vaultprojection.Desired{Key: asked, WorkloadClientID: identity.ClientID}, nil
			})
			desired, err := cfg.nativeKeyHistory.readInventory(t.Context(), key, base)
			if !errors.Is(err, vaultprojection.ErrProjectionUnavailable) || desired.WorkloadClientID != "" {
				t.Fatalf("changed application state could be applied: %+v %v", desired, err)
			}
			if reader.globalCatalogCalls != 1 || reader.globalHistoryCalls != 2 {
				t.Fatal("scoped proof failure reopened the global scan")
			}
		})
	}
}

func TestNativeACLWriterRejectsCrossAccountSubjectCollisionInDiscovery(t *testing.T) {
	reader, apps := nativeACLWriterFixture(t, 2)
	page := reader.catalog[apps[0].scope.ProjectID]
	page.Candidates[0].Identity.SubjectID = apps[0].candidates.Candidates[0].Identity.SubjectID
	cfg := vaultProjectionOwnerConfig{NativeWorkloads: &projectionNativeWorkloads{ClusterID: "cluster"}}
	if _, err := cfg.discoverNativeWorkloads(t.Context(), reader); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) ||
		cfg.nativeKeyHistory != nil || len(cfg.Vault.workloadClients) != 0 || reader.globalHistoryCalls != 0 {
		t.Fatalf("foreign scope collision became available for reconciliation: %v", err)
	}
}

type nativeACLWriterReader struct {
	t                  *testing.T
	catalog            map[string]vaultgrant.NativeWorkloadPage
	history            map[string]vaultgrant.NativeWorkloadKeyPage
	applications       map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture
	globalCatalogCalls int
	globalHistoryCalls int
}

func (r *nativeACLWriterReader) ReadNativeWorkloads(_ context.Context, cursor string) (vaultgrant.NativeWorkloadPage, error) {
	r.t.Helper()
	r.globalCatalogCalls++
	page, ok := r.catalog[cursor]
	if !ok {
		r.t.Fatalf("unexpected global catalog cursor %q", cursor)
	}
	return page, nil
}

func (r *nativeACLWriterReader) ReadNativeWorkloadKeys(_ context.Context, cursor string) (vaultgrant.NativeWorkloadKeyPage, error) {
	r.t.Helper()
	r.globalHistoryCalls++
	page, ok := r.history[cursor]
	if !ok {
		r.t.Fatalf("unexpected global history cursor %q", cursor)
	}
	return page, nil
}

func (r *nativeACLWriterReader) ReadApplicationWorkloads(_ context.Context, app vaultgrant.NativeWorkloadApplication) (vaultgrant.NativeWorkloadPage, error) {
	r.t.Helper()
	data := r.applications[app]
	if data == nil {
		r.t.Fatalf("unexpected catalog scope %+v", app)
	}
	data.catalogCalls++
	page := data.candidates
	page.Candidates = slices.Clone(page.Candidates)
	if data.onMembershipRecheck != nil {
		data.onMembershipRecheck(&page)
	}
	return page, nil
}

func (r *nativeACLWriterReader) ReadApplicationWorkloadKeys(ctx context.Context, app vaultgrant.NativeWorkloadApplication,
	cursor string,
) (vaultgrant.NativeWorkloadKeyPage, error) {
	r.t.Helper()
	if r.applications[app] == nil {
		r.t.Fatalf("unexpected history scope %+v", app)
	}
	reader := nativeApplicationProofReader{t: r.t, want: app, applications: r.applications}
	return reader.ReadApplicationWorkloadKeys(ctx, app, cursor)
}

func nativeACLWriterFixture(t *testing.T, count int) (*nativeACLWriterReader, []*nativeApplicationProofFixture) {
	t.Helper()
	r := &nativeACLWriterReader{t: t, catalog: make(map[string]vaultgrant.NativeWorkloadPage),
		history: make(map[string]vaultgrant.NativeWorkloadKeyPage), applications: make(map[vaultgrant.NativeWorkloadApplication]*nativeApplicationProofFixture)}
	var apps []*nativeApplicationProofFixture
	var older, newer []vaultgrant.NativeWorkloadKey
	var after string
	for i := 1; i <= count; i++ {
		scope := vaultgrant.NativeWorkloadApplication{
			AccountID: fmt.Sprintf("acc%017d", i), ProjectID: fmt.Sprintf("prj%017d", i), ApplicationID: fmt.Sprintf("iap%017d", i),
		}
		subject := fmt.Sprintf("service_account:sva%017d", i)
		previous, current := fmt.Sprintf("soc%017d", i), fmt.Sprintf("soc%017d", count+i)
		identity := vaultgrant.RuntimeBindingIdentity{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
			ApplicationID: scope.ApplicationID, ClusterID: "cluster", SubjectID: subject, ClientID: current}
		first, second := identity, identity
		first.EnvironmentID, second.EnvironmentID = fmt.Sprintf("ien%017d", i), fmt.Sprintf("ien%017d", count+i)
		page := vaultgrant.NativeWorkloadPage{Candidates: []vaultgrant.NativeWorkloadCandidate{{Identity: first}, {Identity: second}}}
		latest := vaultgrant.NativeWorkloadKey{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			SubjectID: subject, ClientID: current, SelectedClientID: current, Generation: 2}
		old := latest
		old.ClientID, old.Generation, old.Retired = previous, 1, true
		older, newer = append(older, old), append(newer, latest)
		app := &nativeApplicationProofFixture{scope: scope, candidates: page, history: map[string]vaultgrant.NativeWorkloadKeyPage{
			"":       {Entries: []vaultgrant.NativeWorkloadKey{old}, NextClientID: previous},
			previous: {Entries: []vaultgrant.NativeWorkloadKey{latest}, NextClientID: current},
			current:  {Entries: []vaultgrant.NativeWorkloadKey{}},
		}}
		apps = append(apps, app)
		r.applications[scope] = app
		if i < count {
			page.NextProjectID = scope.ProjectID
		}
		r.catalog[after] = page
		after = scope.ProjectID
	}
	cursor := older[len(older)-1].ClientID
	r.history[""] = vaultgrant.NativeWorkloadKeyPage{Entries: older, NextClientID: cursor}
	r.history[cursor] = vaultgrant.NativeWorkloadKeyPage{Entries: newer}
	return r, apps
}

func setWriterSelection(pages map[string]vaultgrant.NativeWorkloadKeyPage, client string) {
	for _, page := range pages {
		for i := range page.Entries {
			row := &page.Entries[i]
			row.SelectedClientID, row.Retired = client, row.ClientID != client
		}
	}
}

type nativeDesiredReadFunc func(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Desired, error)

func (f nativeDesiredReadFunc) ReadDesired(ctx context.Context, key vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
	return f(ctx, key)
}

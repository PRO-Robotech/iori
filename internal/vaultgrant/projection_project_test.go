// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	projectReconcilerURI = "spiffe://test.example/projector/project-reconciler"
	projectProofURI      = "spiffe://test.example/projector/proof"
)

func TestProjectProjectionInventory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		peer   string
		edit   func(*projectProjectionFixture)
		reads  int32
		checks int
		count  int // -1 denotes an unavailable inventory.
	}{
		{name: "confirmed", reads: 2, checks: 3, count: 2},
		{name: "confirmed empty", edit: func(f *projectProjectionFixture) { f.snapshot = f.snapshot[:0] }, reads: 2},
		{name: "native Application absence removes descendants", edit: func(f *projectProjectionFixture) {
			f.absent = "iori_application:" + f.snapshot[0].ApplicationID
		}, reads: 2, checks: 1},
		{name: "native Environment absence removes just that Environment", edit: func(f *projectProjectionFixture) {
			f.absent = "iori_environment:" + f.snapshot[1].EnvironmentID
		}, reads: 2, checks: 3, count: 1},
		{name: "proof peer", peer: projectProofURI, count: -1},
		{name: "foreign peer", peer: "spiffe://test.example/projector/other", count: -1},
		{name: "other allowed Project", edit: func(f *projectProjectionFixture) { f.query.Scope.ProjectID = "other-project" }, count: -1},
		{name: "other subject", edit: func(f *projectProjectionFixture) { f.query.Scope.SubjectID = "user:other" }, count: -1},
		{name: "other primary client", edit: func(f *projectProjectionFixture) { f.query.Scope.PrimaryClientID = "other-primary" }, count: -1},
		{name: "other installation", edit: func(f *projectProjectionFixture) { f.query.InstallationID = "other-installation" }, count: -1},
		{name: "other profile", edit: func(f *projectProjectionFixture) { f.query.ProfileDigest = issuerTestDigest("other") }, count: -1},
		{name: "WAL unavailable", edit: func(f *projectProjectionFixture) { f.storeError = store.ErrWALUnavailable }, reads: 1, count: -1},
		{name: "overflow", edit: func(f *projectProjectionFixture) {
			f.snapshot = make([]store.VaultProjectionEnvironment, store.MaxVaultProjectionEnvironments+1)
		}, reads: 1, count: -1},
		{name: "native fact model mismatch", edit: func(f *projectProjectionFixture) { f.badModel = true }, reads: 1, checks: 1, count: -1},
		{name: "unresolved Environment", edit: func(f *projectProjectionFixture) {
			f.unavailable = "iori_environment:" + f.snapshot[1].EnvironmentID
		}, reads: 1, checks: 3, count: -1},
		{name: "WAL snapshot moves", edit: func(f *projectProjectionFixture) { f.current = f.snapshot[:1] }, reads: 2, checks: 3, count: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			if tc.edit != nil {
				tc.edit(f)
			}
			client, err := NewProjectProjectionClient(f.transport(t, tc.peer))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadProjectEnvironments(t.Context(), f.query)
			if tc.count < 0 {
				if got != nil || err != vaultkv.ErrUnavailable {
					t.Fatalf("untrusted inventory = %+v, %v", got, err)
				}
			} else if err != nil || len(got) != tc.count || !f.query.MatchesEnvironments(got) {
				t.Fatalf("project inventory = %+v, %v", got, err)
			}
			for i, environment := range got {
				row := f.snapshot[i]
				if environment.ApplicationID != row.ApplicationID || environment.EnvironmentID != row.EnvironmentID ||
					environment.ApplicationVersion != row.ApplicationVersion.UTC() || environment.EnvironmentVersion != row.EnvironmentVersion.UTC() {
					t.Fatalf("unbound inventory row: %+v", environment)
				}
			}
			if f.reads.Load() != tc.reads || len(f.registrations) != tc.checks {
				t.Fatalf("unexpected inventory reads %d or registration checks %+v", f.reads.Load(), f.registrations)
			}
		})
	}
}

func TestProjectProjectionScopesExactDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		peer         string
		edit         func(*projectProjectionFixture, *ProjectionIntentEnrollment)
		projectReads int32
		allowed      bool
	}{
		{name: "new Environment needs no static enrollment", projectReads: 2, allowed: true},
		{name: "proof peer", peer: projectProofURI},
		{name: "different subject", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) { scope.SubjectID = "user:other" }},
		{name: "different primary", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			scope.PrimaryClientID = "other-primary"
		}},
		{name: "unknown Environment", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			scope.EnvironmentID = "ien-023456789abcdefgh"
		}, projectReads: 2},
		{name: "absent Environment", edit: func(f *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			f.absent = "iori_environment:" + scope.EnvironmentID
		}, projectReads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			scope := f.scope
			scope.EnvironmentID = f.snapshot[1].EnvironmentID
			address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
				ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
			pending := &pendingProjectionFixture{t: t, address: address,
				actor:    store.Creator{SubjectID: scope.SubjectID, SubjectKind: "user", ClientID: scope.PrimaryClientID},
				snapshot: []store.VaultPendingProjectionIntent{}}
			published := &publishedProjectionFixture{t: t, address: address, limit: store.MaxVaultPublishedProjectionPage,
				page: store.VaultPublishedProjectionPage{Epoch: 1, Versions: []store.VaultPublishedProjectionVersion{}}}
			f.authorityConfig.PendingIntents, f.authorityConfig.Published = pending, published
			if tc.edit != nil {
				tc.edit(f, &scope)
			}
			transport := f.transport(t, tc.peer)
			pendingClient, err := NewPendingProjectionClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			publishedClient, err := NewPublishedProjectionClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			q := f.query
			selectors, pendingErr := pendingClient.ReadPendingCandidates(t.Context(), PendingProjectionRequest{
				InstallationID: q.InstallationID, ProfileDigest: q.ProfileDigest, AttemptID: q.AttemptID, Scope: scope})
			page, publishedErr := publishedClient.ReadPublishedVersions(t.Context(), PublishedProjectionRequest{
				InstallationID: q.InstallationID, ProfileDigest: q.ProfileDigest, AttemptID: q.AttemptID, Scope: scope})
			if tc.allowed {
				if pendingErr != nil || selectors == nil || publishedErr != nil || page == nil || page.VaultClientID != "vault-portal" ||
					pending.reads.Load() != 1 || published.reads.Load() != 1 {
					t.Fatalf("authorized discovery failed: %v, %v and %+v, %v", selectors, pendingErr, page, publishedErr)
				}
			} else if pendingErr != vaultkv.ErrUnavailable || publishedErr != vaultkv.ErrUnavailable || selectors != nil || page != nil ||
				pending.reads.Load() != 0 || published.reads.Load() != 0 {
				t.Fatalf("unenrolled discovery reached the store: %v, %v and %+v, %v", selectors, pendingErr, page, publishedErr)
			}
			if f.reads.Load() != tc.projectReads {
				t.Errorf("Project snapshot reads = %d, want %d", f.reads.Load(), tc.projectReads)
			}
		})
	}
}

func TestProjectProjectionScopesCandidatesAndPreservesRevocation(t *testing.T) {
	const secondPeer = "spiffe://test.example/projector/second"
	for _, tc := range []struct {
		name    string
		peer    string
		edit    func(*projectProjectionFixture)
		allowed bool
	}{
		{name: "enrolled candidate", allowed: true},
		{name: "dedicated proof identity", peer: projectProofURI, allowed: true},
		{name: "different actor", edit: func(f *projectProjectionFixture) { f.request.Scope.SubjectID = "user:other" }},
		{name: "different bound Vault client", edit: func(f *projectProjectionFixture) { f.request.Scope.ClientID = "other-vault" }},
		{name: "different installed Project", edit: func(f *projectProjectionFixture) { f.request.Scope.ProjectID = "other-project" }},
		{name: "removed last Project enrollment", edit: func(f *projectProjectionFixture) {
			f.handlerConfig.ProjectEnrollments = f.handlerConfig.ProjectEnrollments[:0]
		}},
		{name: "removed own enrollment while another peer remains", edit: func(f *projectProjectionFixture) {
			f.handlerConfig.CallerURIs = append(f.handlerConfig.CallerURIs, secondPeer)
			f.handlerConfig.ReconcilerURIs = append(f.handlerConfig.ReconcilerURIs, secondPeer)
			f.handlerConfig.ProjectEnrollments[0].CallerURI = secondPeer
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			if tc.edit != nil {
				tc.edit(f)
			}
			client, err := NewProjectionAuthorityClient(f.transport(t, tc.peer))
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := client.ReadCandidate(t.Context(), f.request)
			if tc.allowed {
				if candidate == nil || err != nil || len(f.itemVersions) != 2 || len(f.checks) == 0 {
					t.Fatalf("candidate lost existing exact authorization: %+v, %v", candidate, err)
				}
			} else if candidate != nil || err != vaultkv.ErrUnavailable || len(f.itemVersions) != 0 || len(f.checks) != 0 {
				t.Fatalf("cross-enrollment candidate = %+v, %v", candidate, err)
			}
		})
	}
}

func TestProjectProjectionRejectsAmbiguousOrMixedEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*projectProjectionFixture)
	}{
		{"ambiguous Vault client", func(f *projectProjectionFixture) { f.authorityConfig.ClientBindings["other-primary"] = "vault-portal" }},
		{"unbound primary client", func(f *projectProjectionFixture) {
			f.handlerConfig.ProjectEnrollments[0].Scope.PrimaryClientID = "missing"
		}},
		{"proof peer", func(f *projectProjectionFixture) { f.handlerConfig.ProjectEnrollments[0].CallerURI = projectProofURI }},
		{"missing inventory store", func(f *projectProjectionFixture) { f.authorityConfig.ProjectInventory = nil }},
		{"legacy Pending", func(f *projectProjectionFixture) {
			f.handlerConfig.PendingEnrollments = []ProjectionIntentEnrollment{f.scope}
		}},
		{"legacy Published", func(f *projectProjectionFixture) {
			f.handlerConfig.PublishedEnrollments = []PublishedProjectionEnrollment{{CallerURI: projectReconcilerURI, Scope: f.scope}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			tc.edit(f)
			if handler, err := NewProjectionAuthorityHandler(f.authority(t), f.handlerConfig); handler != nil || err == nil {
				t.Fatal("unsafe Project projection enrollment was accepted")
			}
		})
	}
}

type projectProjectionFixture struct {
	*projectionAuthorityFixture
	authorityConfig     ProjectionAuthorityConfig
	handlerConfig       ProjectionAuthorityHandlerConfig
	query               ProjectProjectionRequest
	scope               ProjectionIntentEnrollment
	snapshot, current   []store.VaultProjectionEnvironment
	storeError          error
	absent, unavailable string
	badModel            bool
	reads               atomic.Int32
	registrationMu      sync.Mutex
	registrations       []RegistrationQuery
}

func newProjectProjectionFixture(t *testing.T) *projectProjectionFixture {
	t.Helper()
	base, profile, grant := newProjectionAuthorityFixture(t)
	candidate, _ := base.setup(t, profile, grant)
	s := candidate.Scope
	scope := ProjectionIntentEnrollment{AccountID: s.AccountID, ProjectID: s.ProjectID,
		ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID, SubjectID: s.SubjectID, PrimaryClientID: "portal"}
	f := &projectProjectionFixture{projectionAuthorityFixture: base, scope: scope,
		query: ProjectProjectionRequest{InstallationID: candidate.InstallationID, ProfileDigest: candidate.ProfileDigest,
			AttemptID: candidate.AttemptID, Scope: scope.projectScope()},
	}
	version := time.Date(2026, 12, 5, 13, 0, 0, 0, time.FixedZone("fixture", 3600))
	f.snapshot = []store.VaultProjectionEnvironment{
		{ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID,
			ApplicationVersion: version, EnvironmentVersion: version.Add(time.Minute)},
		{ApplicationID: s.ApplicationID, EnvironmentID: "ien-223456789abcdefgh",
			ApplicationVersion: version, EnvironmentVersion: version.Add(2 * time.Minute)},
	}
	f.authorityConfig = ProjectionAuthorityConfig{Profile: profile, ModelRevision: "12", ModelDigest: issuerTestDigest("model"),
		ClientBindings: map[string]string{"portal": "vault-portal", "other-primary": "other-vault"}, ProjectInventory: f,
		PendingIntents: &pendingProjectionFixture{t: t}, Published: &publishedProjectionFixture{t: t}}
	f.handlerConfig = ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{projectProofURI, projectReconcilerURI}, ReconcilerURIs: []string{projectReconcilerURI}, Timeout: maxWindow,
		Projects:           []RoleProject{{AccountID: s.AccountID, ProjectID: s.ProjectID}, {AccountID: s.AccountID, ProjectID: "other-project"}},
		ProjectEnrollments: []ProjectProjectionEnrollment{{CallerURI: projectReconcilerURI, Scope: scope.projectScope()}},
	}
	return f
}

func (f *projectProjectionFixture) authority(t *testing.T) *ProjectionAuthority {
	t.Helper()
	authority, err := NewProjectionAuthority(f.authorityConfig, f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

func (f *projectProjectionFixture) transport(t *testing.T, peer string) ownerhttp.Config {
	t.Helper()
	if peer == "" {
		peer = projectReconcilerURI
	}
	handler, err := NewProjectionAuthorityHandler(f.authority(t), f.handlerConfig)
	if err != nil {
		t.Fatal(err)
	}
	return roleOwnerTestTLSClient(t, peer, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("project reconciler sent an unexpected credential")
		}
		handler.ServeHTTP(w, r)
	})
}

func (f *projectProjectionFixture) ReadVaultProjectionEnvironments(_ context.Context, accountID, projectID string) ([]store.VaultProjectionEnvironment, error) {
	if accountID != f.scope.AccountID || projectID != f.scope.ProjectID {
		f.t.Error("project inventory queried different tenant coordinates")
	}
	if reads := f.reads.Add(1); reads > 1 && f.current != nil {
		return f.current, f.storeError
	}
	return f.snapshot, f.storeError
}

func (f *projectProjectionFixture) CheckRegistration(ctx context.Context, query RegistrationQuery) (RegistrationFact, error) {
	if query.Object == "iori_"+f.item.Kind+":"+f.item.ID {
		return f.projectionAuthorityFixture.CheckRegistration(ctx, query)
	}
	f.registrationMu.Lock()
	defer f.registrationMu.Unlock()
	f.registrations = append(f.registrations, query)
	var expected RegistrationQuery
	for _, row := range f.snapshot {
		address := store.Address{AccountID: f.scope.AccountID, ProjectID: f.scope.ProjectID,
			ApplicationID: row.ApplicationID, EnvironmentID: row.EnvironmentID}
		if query.Object == "iori_application:"+row.ApplicationID {
			address.EnvironmentID = ""
			expected.Address, expected.SourceVersion = address, row.ApplicationVersion.UTC().Format(time.RFC3339)
			break
		}
		if query.Object == "iori_environment:"+row.EnvironmentID {
			expected.Address, expected.SourceVersion = address, row.EnvironmentVersion.UTC().Format(time.RFC3339)
			break
		}
	}
	expected.Object, expected.ModelRevision, expected.ModelDigest = query.Object, f.authorityConfig.ModelRevision, f.authorityConfig.ModelDigest
	if query != expected {
		f.t.Errorf("live registration = %+v, want %+v", query, expected)
	}
	if f.unavailable == query.Object {
		return RegistrationFact{}, vaultkv.ErrUnavailable
	}
	fact := RegistrationFact{Query: query, ModelRevision: query.ModelRevision, ModelDigest: query.ModelDigest, Registered: f.absent != query.Object}
	if f.badModel {
		fact.ModelRevision = "13"
	}
	return fact, nil
}

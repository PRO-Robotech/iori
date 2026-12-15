// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
	"strings"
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
		{name: "confirmed", reads: 3, checks: 3, count: 2},
		{name: "confirmed empty", edit: func(f *projectProjectionFixture) { f.snapshot = f.snapshot[:0] }, reads: 2},
		{name: "native Application absence removes descendants", edit: func(f *projectProjectionFixture) {
			f.absent = "iori_application:" + f.snapshot[0].ApplicationID
		}, reads: 3, checks: 1},
		{name: "native Environment absence removes just that Environment", edit: func(f *projectProjectionFixture) {
			f.absent = "iori_environment:" + f.snapshot[1].EnvironmentID
		}, reads: 3, checks: 3, count: 1},
		{name: "proof peer", peer: projectProofURI, count: -1},
		{name: "foreign peer", peer: "spiffe://test.example/projector/other", count: -1},
		{name: "other allowed Project", edit: func(f *projectProjectionFixture) { f.query.Scope.ProjectID = "other-project" }, count: -1},
		{name: "other subject", edit: func(f *projectProjectionFixture) { f.query.Scope.SubjectID = "user:other" }, count: -1},
		{name: "other primary client", edit: func(f *projectProjectionFixture) { f.query.Scope.PrimaryClientID = "other-primary" }, count: -1},
		{name: "other installation", edit: func(f *projectProjectionFixture) { f.query.InstallationID = "other-installation" }, count: -1},
		{name: "other profile", edit: func(f *projectProjectionFixture) { f.query.ProfileDigest = issuerTestDigest("other") }, count: -1},
		{name: "WAL unavailable", edit: func(f *projectProjectionFixture) { f.storeError = store.ErrWALUnavailable }, reads: 1, count: -1},
		{name: "overflow", edit: func(f *projectProjectionFixture) {
			f.countOverride = maxProjectProjectionEnvironments + 1
		}, reads: 1, count: -1},
		{name: "native fact model mismatch", edit: func(f *projectProjectionFixture) { f.badModel = true }, reads: 2, checks: 1, count: -1},
		{name: "unresolved Environment", edit: func(f *projectProjectionFixture) {
			f.unavailable = "iori_environment:" + f.snapshot[1].EnvironmentID
		}, reads: 2, checks: 3, count: -1},
		{name: "WAL snapshot moves", edit: func(f *projectProjectionFixture) { f.current = f.snapshot[:1] }, reads: 3, checks: 3, count: -1},
		{name: "WAL epoch digest changes at the same count", edit: func(f *projectProjectionFixture) {
			f.current = slices.Clone(f.snapshot)
			f.current[1].EnvironmentVersion = f.current[1].EnvironmentVersion.Add(time.Second)
		}, reads: 3, checks: 3, count: -1},
		{name: "WAL page generation changes", edit: func(f *projectProjectionFixture) { f.pageGeneration = 9 }, reads: 2, count: -1},
		{name: "WAL generation changes on final observation", edit: func(f *projectProjectionFixture) { f.finalGeneration = 9 }, reads: 3, checks: 3, count: -1},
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
			f.registrationMu.Lock()
			defer f.registrationMu.Unlock()
			if f.reads.Load() != tc.reads || len(f.registrations) != tc.checks || f.pointReads.Load() != 0 {
				t.Fatalf("unexpected inventory reads %d, point reads %d or registration checks %+v", f.reads.Load(), f.pointReads.Load(), f.registrations)
			}
		})
	}
}

func TestProjectProjectionTraversesLargeInventory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		absent int
	}{
		{name: "over 128 registered Environments"},
		{name: "entire first page absent", absent: store.MaxVaultProjectionEnvironmentPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const size = 129
			f := newProjectProjectionFixture(t)
			row := f.snapshot[0]
			f.snapshot = make([]store.VaultProjectionEnvironment, size)
			for i := range f.snapshot {
				f.snapshot[i] = row
				f.snapshot[i].EnvironmentID = fmt.Sprintf("ien-%017d", i+1)
				if tc.absent != 0 && i >= tc.absent {
					f.snapshot[i].ApplicationID = "iap-1123456789abcdefg"
				}
			}
			if tc.absent != 0 {
				f.absent = "iori_application:" + row.ApplicationID
			}
			client, err := NewProjectProjectionClient(f.transport(t, projectReconcilerURI))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadProjectEnvironments(t.Context(), f.query)
			if err != nil || len(got) != size-tc.absent || f.reads.Load() != 7 || f.pointReads.Load() != 0 {
				t.Fatalf("paged inventory size %d, inventory reads %d, point reads %d, error %v", len(got), f.reads.Load(), f.pointReads.Load(), err)
			}
			for i, environment := range got {
				if environment != projectProjectionFromStore(f.snapshot[i+tc.absent]) {
					t.Fatalf("paged inventory row %d = %+v", i, environment)
				}
			}
		})
	}
}

func TestProjectProjectionRechecksEnrollmentOnContinuation(t *testing.T) {
	for _, peer := range []string{projectProofURI, projectReconcilerURI} {
		t.Run(peer, func(t *testing.T) {
			f := newProjectProjectionFixture(t)
			client, err := NewProjectProjectionClient(f.transport(t, peer))
			if err != nil {
				t.Fatal(err)
			}
			scope := f.query
			if peer == projectReconcilerURI {
				scope.Scope.SubjectID = "user:other"
			}
			row := f.snapshot[0]
			request := projectProjectionPacket{Version: projectProjectionVersion, ProjectProjectionRequest: scope, WALGeneration: "1",
				After: &projectProjectionCursor{ApplicationID: row.ApplicationID, EnvironmentID: row.EnvironmentID}}
			reply, err := client.readProjectReply(t.Context(), request)
			if err != vaultkv.ErrUnavailable || reply.Page != nil || f.reads.Load() != 0 {
				t.Fatalf("unenrolled continuation reached inventory: %+v, reads %d, error %v", reply, f.reads.Load(), err)
			}
		})
	}
}

func TestProjectProjectionScopesExactDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		peer       string
		edit       func(*projectProjectionFixture, *ProjectionIntentEnrollment)
		pointReads int32
		allowed    bool
	}{
		{name: "new Environment needs no static enrollment", pointReads: 2, allowed: true},
		{name: "proof peer", peer: projectProofURI},
		{name: "different subject", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) { scope.SubjectID = "user:other" }},
		{name: "different primary", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			scope.PrimaryClientID = "other-primary"
		}},
		{name: "unknown Environment", edit: func(_ *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			scope.EnvironmentID = "ien-023456789abcdefgh"
		}, pointReads: 2},
		{name: "absent Environment", edit: func(f *projectProjectionFixture, scope *ProjectionIntentEnrollment) {
			f.absent = "iori_environment:" + scope.EnvironmentID
		}, pointReads: 2},
		{name: "point read WAL unavailable", edit: func(f *projectProjectionFixture, _ *ProjectionIntentEnrollment) {
			f.storeError = store.ErrWALUnavailable
		}, pointReads: 2},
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
			if f.reads.Load() != 0 || f.pointReads.Load() != tc.pointReads {
				t.Errorf("Project inventory reads = %d, Environment point reads = %d, want 0 and %d", f.reads.Load(), f.pointReads.Load(), tc.pointReads)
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

func TestClosedProjectionAuthorityDeniesEveryProjectAndEnrollment(t *testing.T) {
	f := newProjectProjectionFixture(t)
	authority := f.authority(t)
	closed := f.handlerConfig
	closed.Projects = []RoleProject{}
	closed.ProjectEnrollments = []ProjectProjectionEnrollment{}
	handler, err := NewProjectionAuthorityHandler(authority, closed)
	if err != nil {
		t.Fatal(err)
	}
	_, workload, _ := runtimeBindingFixtureFor(t)
	for _, test := range []struct {
		name string
		edit func(*ProjectionAuthorityHandlerConfig)
	}{
		{"omitted projects", func(c *ProjectionAuthorityHandlerConfig) { c.Projects = nil }},
		{"project enrollment", func(c *ProjectionAuthorityHandlerConfig) { c.ProjectEnrollments = f.handlerConfig.ProjectEnrollments }},
		{"pending enrollment", func(c *ProjectionAuthorityHandlerConfig) {
			c.ProjectEnrollments = nil
			c.PendingEnrollments = []ProjectionIntentEnrollment{f.scope}
		}},
		{"published enrollment", func(c *ProjectionAuthorityHandlerConfig) {
			c.ProjectEnrollments = nil
			c.PublishedEnrollments = []PublishedProjectionEnrollment{{Scope: f.scope, CallerURI: projectReconcilerURI}}
		}},
		{"workload enrollment", func(c *ProjectionAuthorityHandlerConfig) {
			c.WorkloadEnrollments = []RuntimeBindingEnrollment{{Identity: workload.identity(), CallerURIs: []string{projectProofURI}}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := closed
			test.edit(&config)
			if handler, err := NewProjectionAuthorityHandler(authority, config); handler != nil || err == nil {
				t.Fatal("accepted an omitted Project inventory or enrollment outside the empty inventory")
			}
		})
	}

	peer := roleOwnerTestTLSClient(t, projectReconcilerURI, handler.ServeHTTP)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: peer.RootCAs, Certificates: []tls.Certificate{peer.ClientCertificate},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: maxWindow}
	empty := struct{}{}
	for _, test := range []struct {
		method, path string
		input        any
		status       int
	}{
		{http.MethodPost, ProjectionAuthorityPath, projectionAuthorityRequest{Version: projectionAuthorityVersion, ProjectionCandidateRequest: f.request}, http.StatusForbidden},
		{http.MethodPost, ProjectProjectionPath, projectProjectionPacket{Version: projectProjectionVersion, ProjectProjectionRequest: f.query, EpochOnly: true}, http.StatusForbidden},
		{http.MethodPost, PendingProjectionPath, empty, http.StatusForbidden},
		{http.MethodPost, PublishedProjectionPath, empty, http.StatusForbidden},
		{http.MethodPost, RuntimeBindingPath, empty, http.StatusNotFound},
		{http.MethodPut, ProjectionAuthorityPath, empty, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/enroll-vault-projection-subject", empty, http.StatusNotFound},
		{http.MethodPost, "/v1/identity/entity-alias", empty, http.StatusNotFound},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			body := canonicalGrantTestJSON(t, test.input)
			request, err := http.NewRequestWithContext(t.Context(), test.method, peer.Origin+test.path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("closed projection authority returned %d, want %d", response.StatusCode, test.status)
			}
		})
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.itemVersions) != 0 || f.intentReads != 0 || len(f.checks) != 0 || f.reads.Load() != 0 || f.pointReads.Load() != 0 {
		t.Fatal("closed projection authority reached the WAL or Kaname")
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
	countOverride       int64
	pageGeneration      uint64
	finalGeneration     uint64
	reads               atomic.Int32
	pointReads          atomic.Int32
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

func (f *projectProjectionFixture) checkProject(accountID, projectID string) {
	if accountID != f.scope.AccountID || projectID != f.scope.ProjectID {
		f.t.Error("project inventory queried different tenant coordinates")
	}
}

func (f *projectProjectionFixture) ReadVaultProjectionProjectEpoch(_ context.Context, accountID, projectID string) (store.VaultProjectionProjectEpoch, error) {
	f.checkProject(accountID, projectID)
	rows, generation := f.snapshot, uint64(1)
	if f.reads.Add(1) > 1 {
		if f.current != nil {
			rows = f.current
		}
		if f.finalGeneration != 0 {
			generation = f.finalGeneration
		}
	}
	count := int64(len(rows))
	if f.countOverride != 0 {
		count = f.countOverride
	}
	return store.VaultProjectionProjectEpoch{WALGeneration: generation, Count: count, Digest: issuerTestDigest(fmt.Sprint(rows))}, f.storeError
}

func (f *projectProjectionFixture) ReadVaultProjectionEnvironmentPage(_ context.Context, accountID, projectID string,
	after *store.VaultProjectionEnvironmentCursor, limit int,
) (store.VaultProjectionEnvironmentPage, error) {
	f.checkProject(accountID, projectID)
	f.reads.Add(1)
	if limit != store.MaxVaultProjectionEnvironmentPage {
		f.t.Errorf("inventory read page limit %d", limit)
	}
	remaining := f.snapshot
	if after != nil {
		i := slices.IndexFunc(remaining, func(row store.VaultProjectionEnvironment) bool {
			return row.ApplicationID == after.ApplicationID && row.EnvironmentID == after.EnvironmentID
		})
		if i < 0 {
			return store.VaultProjectionEnvironmentPage{}, store.ErrVaultProjectionEnvironmentCursor
		}
		remaining = remaining[i+1:]
	}
	result := store.VaultProjectionEnvironmentPage{WALGeneration: 1, Environments: remaining}
	if f.pageGeneration != 0 {
		result.WALGeneration = f.pageGeneration
	}
	if len(remaining) > limit {
		result.Environments = remaining[:limit]
		last := remaining[limit-1]
		result.Next = &store.VaultProjectionEnvironmentCursor{ApplicationID: last.ApplicationID, EnvironmentID: last.EnvironmentID}
	}
	return result, f.storeError
}

func (f *projectProjectionFixture) ReadVaultProjectionEnvironment(_ context.Context, address store.Address) (store.VaultProjectionEnvironment, error) {
	f.checkProject(address.AccountID, address.ProjectID)
	f.pointReads.Add(1)
	if f.storeError != nil {
		return store.VaultProjectionEnvironment{}, f.storeError
	}
	for _, row := range f.snapshot {
		if row.ApplicationID == address.ApplicationID && row.EnvironmentID == address.EnvironmentID {
			return row, nil
		}
	}
	return store.VaultProjectionEnvironment{}, store.ErrNotFound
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

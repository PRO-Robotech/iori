// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestHumanProjectionFromReservation(t *testing.T) {
	base, profile, grant := newProjectionAuthorityFixture(t)
	grant.Access.RPC = ioriv1.ConfigService_Create_FullMethodName
	grant.Purpose, grant.Operation = vaultkv.PurposeWrite, vaultkv.OperationCASCreate
	grant.Target.Version, grant.Access.IntentID = 1, scopeTestOp
	marker, err := vaultkv.MarkerName(projectionFixtureNonce)
	if err != nil {
		t.Fatal(err)
	}
	grant.MarkerDigest = taggedSHA256([]byte(marker))
	request, expected := base.setup(t, profile, grant)
	reserved := base.intent.Pending
	row := store.VaultHumanProjectionScope{Address: reserved.Address, SubjectID: reserved.Actor.SubjectID}
	scope := humanProjectionEnrollment(row, "portal")
	roster := &humanProjectionFixture{scopes: []store.VaultHumanProjectionScope{row}}
	pending := &pendingProjectionFixture{t: t, address: row.Address, actor: reserved.Actor,
		snapshot: []store.VaultPendingProjectionIntent{{Address: row.Address, Actor: reserved.Actor, Kind: reserved.Kind,
			ItemID: reserved.ItemID, IntentID: reserved.ID, Action: reserved.Action, Version: reserved.Version}}}
	published := &publishedProjectionFixture{t: t, address: row.Address, limit: 0,
		page: store.VaultPublishedProjectionPage{Versions: []store.VaultPublishedProjectionVersion{}}}
	authority := base.authority(t, profile)
	authority.humanProjection, authority.pending, authority.published = roster, pending, published
	handler, err := NewProjectionAuthorityHandler(authority, ProjectionAuthorityHandlerConfig{
		CallerURIs:      []string{projectReconcilerURI, projectProofURI, "spiffe://test/elsewhere"},
		Projects:        []RoleProject{},
		Timeout:         maxWindow,
		HumanProjection: &HumanProjectionEnrollment{CallerURI: projectReconcilerURI, ProofCallerURI: projectProofURI, PrimaryClientID: "portal"},
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := func(peer string) ownerhttp.Config {
		t.Helper()
		return roleOwnerTestTLSClient(t, peer, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
				t.Error("human projection sent a token")
			}
			handler.ServeHTTP(w, r)
		})
	}
	reconciler := transport(projectReconcilerURI)
	proof := transport(projectProofURI)
	discovery, err := NewHumanProjectionClient(reconciler)
	if err != nil {
		t.Fatal(err)
	}
	query := HumanProjectionRequest{InstallationID: profile.InstallationID, ProfileDigest: profile.VaultProfileDigest, AttemptID: request.AttemptID}
	page, err := discovery.ReadHumanProjectionPage(t.Context(), query)
	if err != nil || page == nil || !slices.Equal(page.Enrollments, []ProjectionIntentEnrollment{scope}) || page.Next != nil {
		t.Fatalf("new personal Project with no static enrollment: %+v, %v", page, err)
	}
	for _, peer := range []ownerhttp.Config{proof, transport("spiffe://test/elsewhere")} {
		client, err := NewHumanProjectionClient(peer)
		if err != nil {
			t.Fatal(err)
		}
		if page, err := client.ReadHumanProjectionPage(t.Context(), query); page != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("non-reconciler obtained roster: %+v, %v", page, err)
		}
	}
	badQuery := query
	badQuery.InstallationID = "other-installation"
	if page, err := discovery.ReadHumanProjectionPage(t.Context(), badQuery); page != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("other installation obtained roster: %+v, %v", page, err)
	}
	badQuery = query
	otherClient := scope
	otherClient.PrimaryClientID = "other-primary"
	badQuery.After = &otherClient
	if page, err := discovery.ReadHumanProjectionPage(t.Context(), badQuery); page != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("other primary client obtained roster: %+v, %v", page, err)
	}
	if len(base.checks) != 0 {
		t.Fatal("scope discovery made a grant decision")
	}

	pendingClient, err := NewPendingProjectionClient(reconciler)
	if err != nil {
		t.Fatal(err)
	}
	pendingQuery := PendingProjectionRequest{InstallationID: query.InstallationID, ProfileDigest: query.ProfileDigest,
		AttemptID: query.AttemptID, Scope: scope}
	selectors, err := pendingClient.ReadPendingCandidates(t.Context(), pendingQuery)
	if err != nil || len(selectors) != 2 || selectors[0] != expected.Scope {
		t.Fatalf("reservation did not yield the exact pending candidates: %+v, %v", selectors, err)
	}
	for _, edit := range []func(*ProjectionIntentEnrollment){
		func(q *ProjectionIntentEnrollment) { q.ProjectID = "neighbor-project" },
		func(q *ProjectionIntentEnrollment) { q.SubjectID = "user:neighbor" },
		func(q *ProjectionIntentEnrollment) { q.SubjectID = "service_account:neighbor" },
		func(q *ProjectionIntentEnrollment) { q.PrimaryClientID = "other-primary" },
	} {
		bad := pendingQuery
		edit(&bad.Scope)
		if selectors, err := pendingClient.ReadPendingCandidates(t.Context(), bad); selectors != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("unrecorded scope obtained pending candidates: %+v, %v", selectors, err)
		}
	}
	if pending.reads.Load() != 1 {
		t.Fatal("unrecorded scope reached the pending inventory")
	}
	publishedClient, err := NewPublishedProjectionClient(reconciler)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := publishedClient.ReadPublishedVersions(t.Context(), PublishedProjectionRequest{
		InstallationID: query.InstallationID, ProfileDigest: query.ProfileDigest, AttemptID: query.AttemptID, Scope: scope, EpochOnly: true,
	}); err != nil || page == nil || page.Versions == nil {
		t.Fatalf("retained scope did not admit its exact empty published inventory: %+v, %v", page, err)
	}

	for _, cfg := range []ownerhttp.Config{reconciler, proof} {
		client, err := NewProjectionAuthorityClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		base.mu.Lock()
		base.denyRelation = "v_createconfig"
		base.mu.Unlock()
		if candidate, err := client.ReadCandidate(t.Context(), request); candidate != nil || err != nil {
			t.Fatalf("retained scope overrode current Kaname denial: %+v, %v", candidate, err)
		}
		base.mu.Lock()
		base.denyRelation = ""
		base.mu.Unlock()
		if candidate, err := client.ReadCandidate(t.Context(), request); candidate == nil || *candidate != expected || err != nil {
			t.Fatalf("fresh favorable Kaname decision did not yield the exact candidate: %+v, %v", candidate, err)
		}
		bad := request
		bad.Scope.ClientID = "other-vault"
		if candidate, err := client.ReadCandidate(t.Context(), bad); candidate != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("another OAuth binding reached the dynamic candidate: %+v, %v", candidate, err)
		}
	}
	base.mu.Lock()
	base.intent.State = store.VaultIntentClosed
	base.mu.Unlock()
	candidateClient, err := NewProjectionAuthorityClient(proof)
	if err != nil {
		t.Fatal(err)
	}
	if candidate, err := candidateClient.ReadCandidate(t.Context(), request); candidate != nil || err != nil {
		t.Fatalf("retained scope kept a closed mutation eligible: %+v, %v", candidate, err)
	}
	if page, err := discovery.ReadHumanProjectionPage(t.Context(), query); page == nil || len(page.Enrollments) != 1 || err != nil {
		t.Fatalf("closed intent's ACL withdrawal scope vanished: %+v, %v", page, err)
	}
}

type humanProjectionFixture struct {
	scopes []store.VaultHumanProjectionScope
}

func (f *humanProjectionFixture) ReadVaultHumanProjectionPage(_ context.Context, primary string, after *store.VaultHumanProjectionScope) (store.VaultHumanProjectionPage, error) {
	if primary != "portal" || after != nil {
		return store.VaultHumanProjectionPage{}, vaultkv.ErrUnavailable
	}
	return store.VaultHumanProjectionPage{Scopes: f.scopes}, nil
}

func (f *humanProjectionFixture) ReadVaultHumanProjectionScope(_ context.Context, primary string, scope store.VaultHumanProjectionScope) (bool, error) {
	return primary == "portal" && slices.Contains(f.scopes, scope), nil
}

func TestHumanProjectionRequiresRosterWithStaticProjects(t *testing.T) {
	fixture := newProjectProjectionFixture(t)
	fixture.authorityConfig.HumanProjection = &humanProjectionFixture{scopes: []store.VaultHumanProjectionScope{}}
	fixture.handlerConfig.HumanProjection = &HumanProjectionEnrollment{
		CallerURI: projectReconcilerURI, ProofCallerURI: projectProofURI, PrimaryClientID: "portal",
	}
	for _, peer := range []string{projectReconcilerURI, projectProofURI} {
		client, err := NewProjectionAuthorityClient(fixture.transport(t, peer))
		if err != nil {
			t.Fatal(err)
		}
		if candidate, err := client.ReadCandidate(t.Context(), fixture.request); candidate != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("static project bypassed roster for %s: %+v, %v", peer, candidate, err)
		}
	}
	reconciler := fixture.transport(t, projectReconcilerURI)
	pendingClient, err := NewPendingProjectionClient(reconciler)
	if err != nil {
		t.Fatal(err)
	}
	query := fixture.query
	if candidates, err := pendingClient.ReadPendingCandidates(t.Context(), PendingProjectionRequest{
		InstallationID: query.InstallationID, ProfileDigest: query.ProfileDigest, AttemptID: query.AttemptID,
		Scope: fixture.scope,
	}); candidates != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("static project bypassed roster for pending candidates: %+v, %v", candidates, err)
	}
	publishedClient, err := NewPublishedProjectionClient(reconciler)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := publishedClient.ReadPublishedVersions(t.Context(), PublishedProjectionRequest{
		InstallationID: query.InstallationID, ProfileDigest: query.ProfileDigest, AttemptID: query.AttemptID,
		Scope: fixture.scope, EpochOnly: true,
	}); page != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("static project bypassed roster for published inventory: %+v, %v", page, err)
	}
	if fixture.authorityConfig.PendingIntents.(*pendingProjectionFixture).reads.Load() != 0 ||
		fixture.authorityConfig.Published.(*publishedProjectionFixture).reads.Load() != 0 {
		t.Fatal("missing roster membership reached exact inventory")
	}
}

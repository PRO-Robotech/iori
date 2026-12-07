// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPublishedProjectionUsesReconcilerEnrollmentAndExactHistory(t *testing.T) {
	const proof = "spiffe://test.example/published/proof"
	const reconciler = "spiffe://test.example/published/reconciler"
	const otherReconciler = "spiffe://test.example/published/elsewhere"
	for _, tc := range []struct {
		name, peer string
		edit       func(*PublishedProjectionRequest, *publishedProjectionFixture)
		wantErr    error
		wantReads  int32
		wantPage   bool
	}{
		{"retained history", reconciler, nil, nil, 1, true},
		{"epoch only", reconciler, func(q *PublishedProjectionRequest, f *publishedProjectionFixture) {
			q.EpochOnly, f.limit = true, 0
			f.page.Versions = []store.VaultPublishedProjectionVersion{}
		}, nil, 1, true},
		{"epoch only absent", reconciler, func(q *PublishedProjectionRequest, f *publishedProjectionFixture) {
			q.EpochOnly, f.limit, f.err = true, 0, store.ErrNotFound
		}, nil, 1, false},
		{"epoch only refuses returned versions", reconciler, func(q *PublishedProjectionRequest, f *publishedProjectionFixture) {
			q.EpochOnly, f.limit = true, 0
		}, vaultkv.ErrUnavailable, 1, false},
		{"epoch only with cursor", reconciler, func(q *PublishedProjectionRequest, _ *publishedProjectionFixture) {
			q.EpochOnly = true
			q.After = &PublishedProjectionCursor{Epoch: "2", Kind: "config", ResourceID: "icf-0123456789abcdefg", Version: "1"}
		}, vaultkv.ErrInvalid, 0, false},
		{"epoch only proof peer", proof, func(q *PublishedProjectionRequest, _ *publishedProjectionFixture) {
			q.EpochOnly = true
		}, vaultkv.ErrUnavailable, 0, false},
		{"proof peer", proof, nil, vaultkv.ErrUnavailable, 0, false},
		{"other reconciler", otherReconciler, nil, vaultkv.ErrUnavailable, 0, false},
		{"other tenant", reconciler, func(q *PublishedProjectionRequest, _ *publishedProjectionFixture) {
			q.Scope.AccountID = "foreign"
		}, vaultkv.ErrUnavailable, 0, false},
		{"other client", reconciler, func(q *PublishedProjectionRequest, _ *publishedProjectionFixture) {
			q.Scope.PrimaryClientID = "foreign"
		}, vaultkv.ErrUnavailable, 0, false},
		{"stale", reconciler, func(q *PublishedProjectionRequest, f *publishedProjectionFixture) {
			q.After = &PublishedProjectionCursor{Epoch: "1", Kind: "config", ResourceID: "icf-0123456789abcdefg", Version: "1"}
			f.after = &store.VaultPublishedProjectionCursor{Epoch: 1, Kind: "config", ItemID: q.After.ResourceID, Version: 1}
			f.err = store.ErrVaultPublishedProjectionEpoch
		}, ErrPublishedProjectionStale, 1, false},
		{"absent", reconciler, func(_ *PublishedProjectionRequest, f *publishedProjectionFixture) {
			f.err = store.ErrNotFound
		}, nil, 1, false},
		{"WAL rejected", reconciler, func(_ *PublishedProjectionRequest, f *publishedProjectionFixture) {
			f.err = store.ErrWALUnavailable
		}, vaultkv.ErrUnavailable, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, profile, grant := newProjectionAuthorityFixture(t)
			exact, _ := base.setup(t, profile, grant)
			scope := ProjectionIntentEnrollment{AccountID: exact.Scope.AccountID, ProjectID: exact.Scope.ProjectID,
				ApplicationID: exact.Scope.ApplicationID, EnvironmentID: exact.Scope.EnvironmentID,
				SubjectID: exact.Scope.SubjectID, PrimaryClientID: "portal"}
			query := PublishedProjectionRequest{InstallationID: exact.InstallationID, ProfileDigest: exact.ProfileDigest,
				AttemptID: exact.AttemptID, Scope: scope}
			addr := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
			f := &publishedProjectionFixture{t: t, address: addr, limit: store.MaxVaultPublishedProjectionPage, page: store.VaultPublishedProjectionPage{Epoch: 2,
				Versions: []store.VaultPublishedProjectionVersion{
					{Kind: "config", ItemID: "icf-0123456789abcdefg", Version: 1},
					{Kind: "config", ItemID: "icf-0123456789abcdefg", Version: 3, Head: true},
					{Kind: "secret", ItemID: "ise-0123456789abcdefg", Version: 1},
				}}}
			if tc.edit != nil {
				tc.edit(&query, f)
			}
			otherScope := scope
			otherScope.EnvironmentID = "ien-923456789abcdefgh"
			authority, err := NewProjectionAuthority(ProjectionAuthorityConfig{Profile: profile, ModelRevision: "12",
				ModelDigest: issuerTestDigest("model"), ClientBindings: map[string]string{"portal": "vault-portal"},
				Published: f}, base, base, base)
			if err != nil {
				t.Fatal(err)
			}
			handler, err := NewProjectionAuthorityHandler(authority, ProjectionAuthorityHandlerConfig{
				CallerURIs: []string{proof, reconciler, otherReconciler}, ReconcilerURIs: []string{reconciler, otherReconciler},
				Projects: []RoleProject{{AccountID: addr.AccountID, ProjectID: addr.ProjectID}}, Timeout: maxWindow,
				PublishedEnrollments: []PublishedProjectionEnrollment{
					{Scope: scope, CallerURI: reconciler}, {Scope: otherScope, CallerURI: otherReconciler},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, tc.peer, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != PublishedProjectionPath || r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
					t.Error("unexpected published authority path or credential")
				}
				handler.ServeHTTP(w, r)
			})
			client, err := NewPublishedProjectionClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			page, err := client.ReadPublishedVersions(t.Context(), query)
			if !errors.Is(err, tc.wantErr) || (page != nil) != tc.wantPage || f.reads.Load() != tc.wantReads {
				t.Fatalf("published inventory = %+v, %v, %d reads", page, err, f.reads.Load())
			}
			if page == nil {
				return
			}
			selectors, ok := page.Selectors(query)
			if query.EpochOnly {
				if !ok || page.Epoch != "2" || page.VaultClientID != "vault-portal" || len(selectors) != 0 || len(base.checks) != 0 {
					t.Fatalf("invalid epoch-only proof: %+v, selectors %+v", page, selectors)
				}
				return
			}
			if !ok || len(selectors) != 8 {
				t.Fatalf("incorrect candidate expansion: %+v", selectors)
			}
			var reads, references []string
			for _, candidate := range selectors {
				if candidate.ClientID != "vault-portal" || candidate.SubjectID != scope.SubjectID {
					t.Fatalf("candidate changed installed subject or Vault client: %+v", candidate)
				}
				if candidate.Purpose == vaultkv.PurposeRead {
					reads = append(reads, candidate.RPC+"@"+candidate.ResourceVersion)
				} else {
					references = append(references, candidate.RPC)
				}
			}
			if !slices.Equal(reads, []string{ioriv1.ConfigService_Get_FullMethodName + "@3", ioriv1.SecretService_ReadValue_FullMethodName + "@1"}) ||
				len(references) != 6 || references[0] != ioriv1.EnvironmentService_ValidateSpec_FullMethodName ||
				references[1] != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName || len(base.checks) != 0 {
				t.Fatalf("public reads or references changed: %v, %v", reads, references)
			}
		})
	}
}

func TestPublishedProjectionPagesRejectReorderedAndRegressingKeys(t *testing.T) {
	base, profile, grant := newProjectionAuthorityFixture(t)
	exact, _ := base.setup(t, profile, grant)
	input := PublishedProjectionRequest{InstallationID: exact.InstallationID, ProfileDigest: exact.ProfileDigest, AttemptID: exact.AttemptID,
		Scope: ProjectionIntentEnrollment{AccountID: exact.Scope.AccountID, ProjectID: exact.Scope.ProjectID,
			ApplicationID: exact.Scope.ApplicationID, EnvironmentID: exact.Scope.EnvironmentID,
			SubjectID: exact.Scope.SubjectID, PrimaryClientID: "portal"}}
	older := PublishedProjectionVersion{Kind: "config", ResourceID: "icf-0123456789abcdefg", Version: "2"}
	current := PublishedProjectionVersion{Kind: "config", ResourceID: older.ResourceID, Version: "10", Head: true}
	secret := PublishedProjectionVersion{Kind: "secret", ResourceID: "ise-0123456789abcdefg", Version: "1", Head: true}
	page := PublishedProjectionPage{Epoch: "3", VaultClientID: "vault-portal"}
	for _, test := range []struct {
		name     string
		after    *PublishedProjectionCursor
		versions []PublishedProjectionVersion
		accepted bool
	}{
		{"numeric order", nil, []PublishedProjectionVersion{older, current, secret}, true},
		{"reversed versions", nil, []PublishedProjectionVersion{current, older}, false},
		{"reversed kinds", nil, []PublishedProjectionVersion{secret, current}, false},
		{"duplicate position", nil, []PublishedProjectionVersion{older, older}, false},
		{"advancing cursor", new(older.cursor("3")), []PublishedProjectionVersion{current, secret}, true},
		{"regressing cursor", new(current.cursor("3")), []PublishedProjectionVersion{older, secret}, false},
		{"incomplete continuation", new(older.cursor("3")), []PublishedProjectionVersion{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input.After, page.Versions = test.after, test.versions
			selectors, ok := page.Selectors(input)
			if ok != test.accepted || (!ok && selectors != nil) {
				t.Fatalf("page ordering decision = %t, selectors %+v", ok, selectors)
			}
		})
	}
}

type publishedProjectionFixture struct {
	t       *testing.T
	address store.Address
	after   *store.VaultPublishedProjectionCursor
	limit   int
	page    store.VaultPublishedProjectionPage
	err     error
	reads   atomic.Int32
}

func (f *publishedProjectionFixture) ReadVaultPublishedProjectionPage(_ context.Context, address store.Address,
	after *store.VaultPublishedProjectionCursor, limit int,
) (store.VaultPublishedProjectionPage, error) {
	f.reads.Add(1)
	if address != f.address || limit != f.limit || (after == nil) != (f.after == nil) ||
		(after != nil && f.after != nil && *after != *f.after) {
		f.t.Error("published discovery queried different coordinates")
	}
	return f.page, f.err
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestProjectCatalogReconcilesNewEnvironmentsAndRemovesObsoleteRules(t *testing.T) {
	config, scope, catalog, environment := projectCatalogFixture()
	second := environment
	second.ApplicationID, second.EnvironmentID = "iap-1123456789abcdefg", "ien-923456789abcdefgh"
	environments := []vaultgrant.ProjectProjectionEnvironment{}
	seen := make(map[string]bool)
	check := func(installation, profile, attempt string) {
		t.Helper()
		if installation != config.InstallationID || profile != config.ProfileDigest || !jwsv1.ValidJTI(attempt) || seen[attempt] {
			t.Fatalf("bad or reused projection request: %s %s %s", installation, profile, attempt)
		}
		seen[attempt] = true
	}
	checkEnvironment := func(enrollment vaultgrant.ProjectionIntentEnrollment) {
		t.Helper()
		if enrollment.AccountID != scope.AccountID || enrollment.ProjectID != scope.ProjectID ||
			enrollment.SubjectID != scope.SubjectID || enrollment.PrimaryClientID != scope.PrimaryClientID ||
			!((enrollment.ApplicationID == environment.ApplicationID && enrollment.EnvironmentID == environment.EnvironmentID) ||
				(enrollment.ApplicationID == second.ApplicationID && enrollment.EnvironmentID == second.EnvironmentID)) {
			t.Fatalf("projection expanded a foreign scope: %+v", enrollment)
		}
	}
	projects := projectCatalogReader(func(_ context.Context, q vaultgrant.ProjectProjectionRequest) ([]vaultgrant.ProjectProjectionEnvironment, error) {
		check(q.InstallationID, q.ProfileDigest, q.AttemptID)
		if q.Scope != scope {
			t.Fatalf("project discovery crossed enrollment: %+v", q.Scope)
		}
		return environments, nil
	})
	pending := pendingCatalogReader(func(_ context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
		check(q.InstallationID, q.ProfileDigest, q.AttemptID)
		checkEnvironment(q.Scope)
		if q.Scope.EnvironmentID == environment.EnvironmentID {
			return projectTestPending(q.Scope), nil
		}
		return []vaultgrant.ProjectionCandidateSelector{}, nil
	})
	published := publishedCatalogReader(func(_ context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
		check(q.InstallationID, q.ProfileDigest, q.AttemptID)
		checkEnvironment(q.Scope)
		return projectTestPublished("1", !q.EpochOnly && q.Scope.EnvironmentID == second.EnvironmentID), nil
	})
	var candidateChecks int
	candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		check(q.InstallationID, q.ProfileDigest, q.AttemptID)
		checkEnvironment(vaultgrant.ProjectionIntentEnrollment{AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID,
			ApplicationID: q.Scope.ApplicationID, EnvironmentID: q.Scope.EnvironmentID, SubjectID: q.Scope.SubjectID, PrimaryClientID: scope.PrimaryClientID})
		if q.Scope.ClientID != "vault-client" {
			t.Fatalf("wrong Vault client: %+v", q.Scope)
		}
		candidateChecks++
		return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
	})
	source := newProjectCatalogFixtureSource(t, config, catalog, candidates, pending, published, projects)
	key, _, native, reconciler := projectCatalogReconciler(t, config, source)
	if rev, err := reconciler.Reconcile(t.Context(), key); err != nil || rev.Number != 1 || native.policy != `{"path":{}}` || candidateChecks != 0 {
		t.Fatalf("initial empty Project did not apply an empty policy: %+v, %v, %s", rev, err, native.policy)
	}
	environments = append(environments, environment, second)
	// Five candidates at discovery, under the reservation, after the WAL
	// start confirmation and before publication.
	if rev, err := reconciler.Reconcile(t.Context(), key); err != nil || rev.Number != 2 || candidateChecks != 4*5 ||
		!strings.Contains(native.policy, "/"+environment.EnvironmentID+"/config/icf-0123456789abcdefg/1") ||
		!strings.Contains(native.policy, "/"+second.EnvironmentID+"/secret/ise-0123456789abcdefg/3") {
		t.Fatalf("new environments didn't receive their exact rules: %+v, %v, checks=%d, %s", rev, err, candidateChecks, native.policy)
	}
	environments = environments[:0]
	if rev, err := reconciler.Reconcile(t.Context(), key); err != nil || rev.Number != 3 || native.policy != `{"path":{}}` {
		t.Fatalf("confirmed empty Project did not revoke its rules: %+v, %v, %s", rev, err, native.policy)
	}
}

func TestProjectCatalogKeepsUncertainInventoryOutOfNativePolicy(t *testing.T) {
	dependencyErr := errors.New("owner failure containing private account, project, and subject IDs")
	for _, tc := range []struct {
		change string
		reason string
	}{
		{change: "application version changed", reason: "project_inventory_changed"},
		{change: "environment version changed", reason: "project_inventory_changed"},
		{change: "environment added", reason: "project_inventory_changed"},
		{change: "environment removed", reason: "project_inventory_changed"},
		{change: "project unavailable"},
		{change: "null project snapshot"},
		{change: "pending closed", reason: "pending_candidates_changed"},
		{change: "pending grew", reason: "pending_candidates_changed"},
		{change: "pending unavailable"},
		{change: "null pending snapshot"},
		{change: "published epoch decreased", reason: "published_inventory_changed"},
		{change: "published client changed", reason: "published_inventory_changed"},
		{change: "published unavailable"},
		{change: "malformed published epoch"},
		{change: "published environment absent"},
	} {
		change := tc.change
		t.Run(change, func(t *testing.T) {
			config, _, catalog, environment := projectCatalogFixture()
			var checked bool
			var pendingReads int
			projects := projectCatalogReader(func(_ context.Context, _ vaultgrant.ProjectProjectionRequest) ([]vaultgrant.ProjectProjectionEnvironment, error) {
				if checked {
					switch change {
					case "application version changed":
						environment.ApplicationVersion = environment.ApplicationVersion.Add(time.Second)
					case "environment version changed":
						environment.EnvironmentVersion = environment.EnvironmentVersion.Add(time.Second)
					case "environment added":
						second := environment
						second.EnvironmentID = "ien-923456789abcdefgh"
						return []vaultgrant.ProjectProjectionEnvironment{environment, second}, nil
					case "environment removed":
						return []vaultgrant.ProjectProjectionEnvironment{}, nil
					case "project unavailable":
						return nil, dependencyErr
					case "null project snapshot":
						return nil, nil
					}
				}
				return []vaultgrant.ProjectProjectionEnvironment{environment}, nil
			})
			pending := pendingCatalogReader(func(_ context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
				pendingReads++
				first := projectTestPending(q.Scope)
				if checked {
					switch change {
					case "pending closed":
						return first[:0], nil
					case "pending grew":
						write, recover := first[0], first[1]
						write.IntentID, recover.IntentID = "ior1123456789abcdefg", "ior1123456789abcdefg"
						return append(first, write, recover), nil
					case "pending unavailable":
						return first[:0], dependencyErr
					case "null pending snapshot":
						return nil, nil
					}
				}
				return first, nil
			})
			published := publishedCatalogReader(func(_ context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
				if change == "published environment absent" {
					return nil, nil
				}
				if q.EpochOnly {
					switch change {
					case "published epoch decreased":
						return projectTestPublished("0", false), nil
					case "published client changed":
						page := projectTestPublished("1", false)
						page.VaultClientID = "other-vault-client"
						return page, nil
					case "published unavailable":
						return projectTestPublished("0", false), dependencyErr
					case "malformed published epoch":
						return projectTestPublished("private-epoch", false), nil
					}
				}
				return projectTestPublished("1", !q.EpochOnly), nil
			})
			candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
				checked = true
				return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
			})
			source := newProjectCatalogFixtureSource(t, config, catalog, candidates, pending, published, projects)
			_, journal, native, reconciler := projectCatalogReconciler(t, config, source)
			reconciler.source = &WorkloadInventory{base: source}
			want := "subject_kind=user: stage=read_desired"
			if tc.reason != "" {
				want += " reason=" + tc.reason
			}
			want += ": " + ErrProjectionUnavailable.Error()
			err := reconciler.ReconcileCatalog(t.Context(), source)
			if !errors.Is(err, ErrProjectionUnavailable) || errors.Is(err, dependencyErr) || err.Error() != want ||
				journal.revision != (Revision{}) || journal.pending || journal.disabled || len(native.writes) != 0 {
				t.Fatalf("inventory refusal = %v, want %q, journal=%+v, writes=%v", err, want, journal, native.writes)
			}
			if (change == "pending closed" || change == "pending grew") && pendingReads != 2 {
				t.Fatalf("static Project catalog re-read pending candidates %d times, want 2", pendingReads)
			}
		})
	}
}

func TestProjectCatalogRejectsMixedAndDuplicateEnrollments(t *testing.T) {
	config, scope, _, environment := projectCatalogFixture()
	other := scope
	other.SubjectID = "user:bob"
	otherClient := scope
	otherClient.PrimaryClientID = "other-client"
	exact := vaultgrant.ProjectionIntentEnrollment{AccountID: "other-account", ProjectID: scope.ProjectID, SubjectID: other.SubjectID,
		PrimaryClientID: scope.PrimaryClientID, ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID}
	projects := projectCatalogReader(func(context.Context, vaultgrant.ProjectProjectionRequest) ([]vaultgrant.ProjectProjectionEnvironment, error) {
		t.Fatal("invalid catalog performed discovery")
		return nil, nil
	})
	for _, tc := range []struct {
		name      string
		scopes    []vaultgrant.ProjectProjectionScope
		other     CatalogSubject
		discovery vaultgrant.ProjectProjectionSource
	}{
		{name: "different subject", scopes: []vaultgrant.ProjectProjectionScope{other}, discovery: projects},
		{name: "duplicate project with another client", scopes: []vaultgrant.ProjectProjectionScope{scope, otherClient}, discovery: projects},
		{name: "missing source", scopes: []vaultgrant.ProjectProjectionScope{scope}},
		{name: "static candidate on different subject", scopes: []vaultgrant.ProjectProjectionScope{scope}, discovery: projects,
			other: CatalogSubject{Candidates: projectTestPending(exact)}},
		{name: "exact pending on different subject", scopes: []vaultgrant.ProjectProjectionScope{scope}, discovery: projects,
			other: CatalogSubject{PendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{exact}}},
		{name: "exact published on different subject", scopes: []vaultgrant.ProjectProjectionScope{scope}, discovery: projects,
			other: CatalogSubject{PublishedEnrollments: []vaultgrant.ProjectionIntentEnrollment{exact}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otherSubject := tc.other
			otherSubject.SubjectID = other.SubjectID
			if otherSubject.Candidates == nil {
				otherSubject.Candidates = []vaultgrant.ProjectionCandidateSelector{}
			}
			catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: scope.SubjectID,
				Candidates: []vaultgrant.ProjectionCandidateSelector{}, ProjectEnrollments: tc.scopes}, otherSubject}}
			ids := map[string]string{scope.SubjectID: projectionEntity, other.SubjectID: "bob-entity"}
			if source, err := NewCatalogSource(config, catalog, ids, new(catalogCandidateReader),
				new(pendingCatalogReader), new(publishedCatalogReader), tc.discovery); source != nil || !errors.Is(err, ErrProjectionUnavailable) {
				t.Fatalf("invalid catalog was accepted: %v", err)
			}
		})
	}
}

func projectCatalogFixture() (Config, vaultgrant.ProjectProjectionScope, Catalog, vaultgrant.ProjectProjectionEnvironment) {
	scope := vaultgrant.ProjectProjectionScope{AccountID: "account-a", ProjectID: "project-a", SubjectID: "user:alice", PrimaryClientID: "api"}
	catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: scope.SubjectID, Candidates: []vaultgrant.ProjectionCandidateSelector{},
		ProjectEnrollments: []vaultgrant.ProjectProjectionScope{scope}}}}
	version := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	environment := vaultgrant.ProjectProjectionEnvironment{ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh",
		ApplicationVersion: version, EnvironmentVersion: version}
	return catalogFixtureConfig(), scope, catalog, environment
}

func projectTestPending(scope vaultgrant.ProjectionIntentEnrollment) []vaultgrant.ProjectionCandidateSelector {
	write := vaultgrant.ProjectionCandidateSelector{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID, SubjectID: scope.SubjectID,
		ClientID: "vault-client", Kind: "config", ResourceID: "icf-0123456789abcdefg", ResourceVersion: "1",
		Purpose: vaultkv.PurposeWrite, RPC: ioriv1.ConfigService_Create_FullMethodName, IntentID: "ior0123456789abcdefg"}
	recover := write
	recover.Purpose = vaultkv.PurposeRecover
	return []vaultgrant.ProjectionCandidateSelector{write, recover}
}

func projectTestPublished(epoch string, withVersion bool) *vaultgrant.PublishedProjectionPage {
	page := &vaultgrant.PublishedProjectionPage{Epoch: epoch, VaultClientID: "vault-client", Versions: []vaultgrant.PublishedProjectionVersion{}}
	if withVersion {
		page.Versions = append(page.Versions, vaultgrant.PublishedProjectionVersion{
			Kind: "secret", ResourceID: "ise-0123456789abcdefg", Version: "3", Head: true})
	}
	return page
}

func newProjectCatalogFixtureSource(t *testing.T, config Config, catalog Catalog, candidates catalogCandidateReader,
	pending pendingCatalogReader, published publishedCatalogReader, projects projectCatalogReader,
) *CatalogSource {
	t.Helper()
	source, err := NewCatalogSource(config, catalog, map[string]string{catalog.Subjects[0].SubjectID: projectionEntity},
		candidates, pending, published, projects)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func projectCatalogReconciler(t *testing.T, config Config, source *CatalogSource) (ProjectionKey, *reconcileTestJournal, *reconcileTestVault, *Reconciler) {
	t.Helper()
	key := source.Keys()[0]
	journal := &reconcileTestJournal{}
	native := &reconcileTestVault{subject: VaultSubject{EntityID: projectionEntity, EffectivePolicies: []string{PolicyName(key)}}}
	reconciler, err := NewReconciler(config, journal, native, source)
	if err != nil {
		t.Fatal(err)
	}
	return key, journal, native, reconciler
}

type projectCatalogReader func(context.Context, vaultgrant.ProjectProjectionRequest) ([]vaultgrant.ProjectProjectionEnvironment, error)

func (f projectCatalogReader) ReadProjectEnvironments(ctx context.Context, q vaultgrant.ProjectProjectionRequest) ([]vaultgrant.ProjectProjectionEnvironment, error) {
	return f(ctx, q)
}

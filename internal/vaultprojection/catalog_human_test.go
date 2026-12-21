// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

type humanCatalogReader func(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error)

func (f humanCatalogReader) ReadHumanProjectionPage(ctx context.Context, q vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
	return f(ctx, q)
}

func TestHumanCatalogPrioritizesNewScopesWithoutDroppingEarlierSubjects(t *testing.T) {
	workload := ProjectionKey{SubjectID: "service_account:workload"}
	a := ProjectionKey{SubjectID: "user:a"}
	b := ProjectionKey{SubjectID: "user:b"}
	z := ProjectionKey{SubjectID: "user:z"}
	environment := vaultgrant.ProjectionIntentEnrollment{EnvironmentID: "ien-first"}
	additional := vaultgrant.ProjectionIntentEnrollment{EnvironmentID: "ien-second"}
	var prior HumanCatalogOrder
	source := &CatalogSource{humanVaultClient: "vault-client", subjects: map[ProjectionKey]catalogEntry{
		a: {pendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{environment}},
		b: {pendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{environment}},
	}}
	source.PrioritizeNewHumanScopes(&prior)
	keys := []ProjectionKey{workload, a, b}
	source.orderChangedHumanSubjects(keys)
	if !slices.Equal(keys, []ProjectionKey{workload, a, b}) {
		t.Fatalf("initial inventory changed the default order: %v", keys)
	}
	source.subjects[a] = catalogEntry{pendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{environment, additional}}
	source.subjects[z] = catalogEntry{pendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{environment}}
	source.PrioritizeNewHumanScopes(&prior)
	keys = []ProjectionKey{workload, a, b, z}
	source.orderChangedHumanSubjects(keys)
	if !slices.Equal(keys, []ProjectionKey{a, z, workload, b}) {
		t.Fatalf("changed and new subjects did not go first in the same full pass: %v", keys)
	}
	source.PrioritizeNewHumanScopes(&prior)
	keys = []ProjectionKey{workload, a, b, z}
	source.orderChangedHumanSubjects(keys)
	if !slices.Equal(keys, []ProjectionKey{workload, a, b, z}) {
		t.Fatalf("unchanged subjects retained priority across passes: %v", keys)
	}
}

func TestHumanCatalogDiscoversNewScopeAndRetainsItAfterRevocation(t *testing.T) {
	config, project, _, environment := projectCatalogFixture()
	config.HumanPolicies = true
	scope := vaultgrant.ProjectionIntentEnrollment{
		AccountID: project.AccountID, ProjectID: project.ProjectID, ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID,
		SubjectID: "user:usr0123456789abcdefg", PrimaryClientID: project.PrimaryClientID,
	}
	var pendingPresent, environmentPresent, authorized bool
	pending := pendingCatalogReader(func(_ context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
		if q.Scope != scope {
			t.Fatalf("unexpected pending scope %+v", q.Scope)
		}
		if pendingPresent {
			return projectTestPending(scope), nil
		}
		return []vaultgrant.ProjectionCandidateSelector{}, nil
	})
	published := publishedCatalogReader(func(_ context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
		if q.Scope != scope {
			t.Fatalf("unexpected published scope %+v", q.Scope)
		}
		if !environmentPresent {
			return nil, nil
		}
		return projectTestPublished("0", false), nil
	})
	candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		if q.Scope.SubjectID != scope.SubjectID || q.Scope.EnvironmentID != scope.EnvironmentID {
			t.Fatalf("unexpected candidate scope %+v", q.Scope)
		}
		if !authorized {
			return nil, nil
		}
		return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
	})
	list := humanCatalogReader(func(_ context.Context, q vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
		if q.InstallationID != config.InstallationID || q.ProfileDigest != config.ProfileDigest || q.After != nil {
			t.Fatalf("unexpected inventory request %+v", q)
		}
		return &vaultgrant.HumanProjectionPage{Enrollments: []vaultgrant.ProjectionIntentEnrollment{scope}}, nil
	})
	catalog, err := NewHumanCatalogSource(t.Context(), config, scope.PrimaryClientID, "vault-client", list, candidates, pending, published)
	if err != nil || len(catalog.Keys()) != 1 {
		t.Fatalf("new subject was not discovered: %v", err)
	}
	key := catalog.Keys()[0]

	pendingPresent, environmentPresent, authorized = true, true, true
	desired, err := catalog.ReadDesired(t.Context(), key)
	if err != nil || !desired.HumanPolicy || desired.EntityID != "" || len(desired.Rules) != 2 {
		t.Fatalf("first authorized Create did not project the write and recovery paths: %+v, %v", desired, err)
	}
	compiled, ok := compileProjection(desired, config.Endpoint.KVMount)
	if !ok || !strings.Contains(compiled.policy, scope.EnvironmentID) {
		t.Fatalf("policy does not contain exact scope: %s", compiled.policy)
	}

	authorized = false
	desired, err = catalog.ReadDesired(t.Context(), key)
	if err != nil || len(desired.Rules) != 0 {
		t.Fatalf("revoked candidate remained in desired policy: %+v, %v", desired, err)
	}
	pendingPresent, environmentPresent = false, false
	desired, err = catalog.ReadDesired(t.Context(), key)
	if err != nil || !desired.HumanPolicy || len(desired.Rules) != 0 {
		t.Fatalf("retired environment did not produce an explicit empty policy: %+v, %v", desired, err)
	}

	scope.PrimaryClientID = "another-portal"
	if _, err := NewHumanCatalogSource(t.Context(), config, project.PrimaryClientID, "vault-client", list, candidates, pending, published); !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("inventory admitted another portal: %v", err)
	}

	t.Run("unavailable scope RPC", func(t *testing.T) {
		cause := errors.New(`POST https://fixture.invalid/projection?attempt=fixture-id: Authorization: Bearer fixture-token; body={"fixture":"response"}`)
		unavailable := humanCatalogReader(func(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
			return nil, cause
		})
		source, err := NewHumanCatalogSource(t.Context(), config, project.PrimaryClientID, "vault-client", unavailable, candidates, pending, published)
		if source != nil || !errors.Is(err, ErrProjectionUnavailable) || errors.Is(err, cause) ||
			err.Error() != "read human projection scopes via Iori API: unavailable" {
			t.Fatalf("scope read did not fail closed at the RPC stage: source=%v error=%v", source != nil, err)
		}
	})
}

func TestHumanCatalogRecoversSettledProjectionUsingFreshAuthority(t *testing.T) {
	ctx := t.Context()
	config, project, _, environment := projectCatalogFixture()
	config.HumanPolicies = true
	scope := vaultgrant.ProjectionIntentEnrollment{
		AccountID: project.AccountID, ProjectID: project.ProjectID, ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID,
		SubjectID: "user:usr0123456789abcdefg", PrimaryClientID: project.PrimaryClientID,
	}
	available, allowed := false, true
	candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		if !available {
			return nil, errors.New("upstream error containing " + scope.SubjectID)
		}
		if !allowed {
			return nil, nil
		}
		return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
	})
	list := humanCatalogReader(func(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
		return &vaultgrant.HumanProjectionPage{Enrollments: []vaultgrant.ProjectionIntentEnrollment{scope}}, nil
	})
	pending := pendingCatalogReader(func(context.Context, vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
		return projectTestPending(scope), nil
	})
	published := publishedCatalogReader(func(context.Context, vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
		return projectTestPublished("0", false), nil
	})
	catalog, err := NewHumanCatalogSource(ctx, config, scope.PrimaryClientID, "vault-client", list, candidates, pending, published)
	if err != nil {
		t.Fatal(err)
	}
	key := catalog.Keys()[0]
	journal := &reconcileTestJournal{}
	native := &humanCatalogTestVault{&reconcileTestVault{versioned: true}}
	writer, err := NewReconciler(config, journal, native, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ReconcileCatalog(ctx, catalog); !errors.Is(err, ErrProjectionUnavailable) ||
		!strings.Contains(err.Error(), "subject_kind=user: stage=read_desired") || strings.Contains(err.Error(), scope.SubjectID) ||
		journal.revision != (Revision{}) || len(native.writes) != 0 {
		t.Fatalf("unavailable desired state changed the projection or disclosed its subject: %v", err)
	}

	available = true
	native.afterWrite = func() { allowed = false }
	if err := writer.ReconcileCatalog(ctx, catalog); !errors.Is(err, ErrProjectionSettledWithoutProof) ||
		!strings.Contains(err.Error(), "stage=recheck_desired_before_publish") || strings.Contains(err.Error(), scope.SubjectID) ||
		!journal.disabled || journal.pending || journal.revision.Number != 1 || len(native.writes) != 1 {
		t.Fatalf("changed authorization did not close the exact first revision: %v, journal=%+v, writes=%v", err, journal, native.writes)
	}
	rule := catalogFixtureACL(config.Endpoint.KVMount, projectTestPending(scope)[0])
	if _, err := writer.reader.ReadVerified(ctx, key, []vaultgrant.ACLProfile{rule}); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("a disabled head returned a protected proof: %v", err)
	}

	if err := writer.ReconcileCatalog(ctx, catalog); err != nil {
		t.Fatal(err)
	}
	if got, err := writer.reader.ReadVerified(ctx, key, nil); err != nil || got.Number != 2 ||
		journal.disabled || journal.pending || !slices.Equal(native.writeVersions, []int{-1, 1}) || native.policy != `{"path":{}}` {
		t.Fatalf("fresh reconciliation did not publish a newer empty ACL: %+v, %v, writes=%v", got, err, native.writes)
	}
	if _, err := writer.reader.ReadVerified(ctx, key, []vaultgrant.ACLProfile{rule}); !errors.Is(err, ErrProjectionNotReady) {
		t.Fatalf("the recovered revision re-granted the revoked right: %v", err)
	}
}

type humanCatalogTestVault struct{ *reconcileTestVault }

func (*humanCatalogTestVault) VerifyHumanProjectionIdentity(context.Context, string) error {
	return nil
}

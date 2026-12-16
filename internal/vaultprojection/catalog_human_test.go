// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

type humanCatalogReader func(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error)

func (f humanCatalogReader) ReadHumanProjectionPage(ctx context.Context, q vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
	return f(ctx, q)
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
}

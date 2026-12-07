// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestCatalogReconcilesNewPendingIntentThroughExactCandidateChecks(t *testing.T) {
	const entity = "fixture-entity"
	config := Config{InstallationID: "fixture", ProfileDigest: "sha256:" + strings.Repeat("5", 64)}
	enrollment := vaultgrant.ProjectionIntentEnrollment{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh", SubjectID: "user:alice", PrimaryClientID: "api"}
	write := vaultgrant.ProjectionCandidateSelector{AccountID: enrollment.AccountID, ProjectID: enrollment.ProjectID,
		ApplicationID: enrollment.ApplicationID, EnvironmentID: enrollment.EnvironmentID, SubjectID: enrollment.SubjectID,
		ClientID: "vault-client", Kind: "config", ResourceID: "icf-0123456789abcdefg", ResourceVersion: "1",
		Purpose: vaultkv.PurposeWrite, RPC: ioriv1.ConfigService_Create_FullMethodName, IntentID: "ior0123456789abcdefg"}
	recovery := write
	recovery.Purpose = vaultkv.PurposeRecover
	static := write
	static.ResourceID, static.ResourceVersion = "icf-1123456789abcdefg", "2"
	static.Purpose, static.RPC, static.IntentID = vaultkv.PurposeRead, ioriv1.ConfigService_Get_FullMethodName, ""
	catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: enrollment.SubjectID,
		Candidates: []vaultgrant.ProjectionCandidateSelector{static}, PendingEnrollments: []vaultgrant.ProjectionIntentEnrollment{enrollment}}}}

	pending := []vaultgrant.ProjectionCandidateSelector{write, recovery}
	var discoveryErr error
	discovery := pendingCatalogReader(func(_ context.Context, query vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
		if query.Scope != enrollment || query.InstallationID != config.InstallationID || query.ProfileDigest != config.ProfileDigest ||
			!jwsv1.ValidJTI(query.AttemptID) {
			t.Fatalf("discovery received a different enrollment: %+v", query)
		}
		return pending, discoveryErr
	})
	var checks []vaultgrant.ProjectionCandidateSelector
	challenges := make(map[string]struct{})
	var revoke, fail bool
	exact := catalogCandidateReader(func(_ context.Context, request vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		checks = append(checks, request.Scope)
		if _, reused := challenges[request.AttemptID]; reused || !jwsv1.ValidJTI(request.AttemptID) {
			t.Fatal("catalog reused a candidate check challenge")
		}
		challenges[request.AttemptID] = struct{}{}
		switch request.Scope {
		case static:
			return &vaultgrant.ProjectionCandidate{Scope: static, ACL: vaultgrant.ACLProfile{Path: "static-data", Capability: "read"}}, nil
		case write, recovery:
			if fail && request.Scope == recovery {
				return nil, errors.New("IAM unavailable")
			}
			if revoke {
				return nil, nil
			}
			return &vaultgrant.ProjectionCandidate{Scope: request.Scope,
				ACL: vaultgrant.ACLProfile{Path: string(request.Scope.Purpose), Capability: "create"}}, nil
		default:
			t.Fatalf("foreign candidate reached IAM: %+v", request.Scope)
			return nil, nil
		}
	})
	source, err := NewCatalogSource(config, catalog, map[string]string{enrollment.SubjectID: entity}, exact, discovery)
	if err != nil {
		t.Fatal(err)
	}
	key := source.Keys()[0]
	desired, err := source.ReadDesired(t.Context(), key)
	if err != nil || desired.EntityID != entity || len(desired.Rules) != 3 ||
		!slices.Equal(checks, []vaultgrant.ProjectionCandidateSelector{static, write, recovery}) {
		t.Fatalf("static and newly reserved candidates did not undergo exact checks: %+v, %v", desired, err)
	}
	revoke = true
	if desired, err := source.ReadDesired(t.Context(), key); err != nil || len(desired.Rules) != 1 {
		t.Fatalf("IAM refusal stayed in the desired policy: %+v, %v", desired, err)
	}
	revoke, fail = false, true
	if desired, err := source.ReadDesired(t.Context(), key); desired.Key != (ProjectionKey{}) || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("failed exact candidate returned a partial policy: %+v, %v", desired, err)
	}
	fail = false
	pending = []vaultgrant.ProjectionCandidateSelector{}
	checks = nil
	if desired, err := source.ReadDesired(t.Context(), key); err != nil || len(desired.Rules) != 1 ||
		!slices.Equal(checks, []vaultgrant.ProjectionCandidateSelector{static}) {
		t.Fatalf("closed or committed intent stayed in the desired policy: %+v, %v", desired, err)
	}
	for _, broken := range [][]vaultgrant.ProjectionCandidateSelector{nil, {write}, {recovery, write}} {
		pending, checks = broken, nil
		if desired, err := source.ReadDesired(t.Context(), key); desired.Key != (ProjectionKey{}) ||
			!errors.Is(err, ErrProjectionUnavailable) || len(checks) != 0 {
			t.Fatalf("broken feed produced a partial policy decision: %+v, %v", desired, err)
		}
	}
	pending = []vaultgrant.ProjectionCandidateSelector{write, recovery}
	pending[0].AccountID, pending[1].AccountID = "foreign", "foreign"
	if desired, err := source.ReadDesired(t.Context(), key); desired.Key != (ProjectionKey{}) || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("foreign tenant feed produced a policy: %+v, %v", desired, err)
	}
	pending = []vaultgrant.ProjectionCandidateSelector{}
	discoveryErr = errors.New("WAL unavailable")
	if desired, err := source.ReadDesired(t.Context(), key); desired.Key != (ProjectionKey{}) || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("failed feed was treated as empty: %+v, %v", desired, err)
	}
	catalog.Subjects[0].PendingEnrollments[0].SubjectID = "user:other"
	if source, err := NewCatalogSource(config, catalog, map[string]string{enrollment.SubjectID: entity}, exact, discovery); source != nil ||
		!errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("catalog enrolled a foreign subject: %+v, %v", source, err)
	}
}

type pendingCatalogReader func(context.Context, vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error)

func (f pendingCatalogReader) ReadPendingCandidates(ctx context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
	return f(ctx, q)
}

type catalogCandidateReader func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error)

func (f catalogCandidateReader) ReadCandidate(ctx context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
	return f(ctx, q)
}

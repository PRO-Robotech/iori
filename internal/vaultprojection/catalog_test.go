// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestClosedCatalogRequiresExplicitEmptyInventoryAndDeniesUnknownSubjects(t *testing.T) {
	config := catalogFixtureConfig()
	empty := Catalog{Version: 1, Subjects: []CatalogSubject{}}
	emptyEntities := map[string]string{}
	authority := catalogCandidateReader(func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		t.Fatal("unenrolled subject reached the candidate authority")
		return nil, nil
	})
	source, err := NewCatalogSource(config, empty, emptyEntities, authority, nil, nil)
	if err != nil || len(source.Keys()) != 0 {
		t.Fatalf("closed catalog did not start empty: %v", err)
	}
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: "user:unknown"}
	if desired, err := source.ReadDesired(t.Context(), key); !errors.Is(err, ErrProjectionUnavailable) || desired.Key != (ProjectionKey{}) {
		t.Fatalf("closed catalog returned a policy for an unenrolled subject: %+v, %v", desired, err)
	}
	for _, tc := range []struct {
		name     string
		catalog  Catalog
		entities map[string]string
	}{
		{"missing catalog subjects", Catalog{Version: 1}, emptyEntities},
		{"missing readback subjects", empty, nil},
		{"subject exists in readback only", empty, map[string]string{"user:unknown": "entity"}},
		{"subject exists in catalog only", Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: "user:unknown"}}}, emptyEntities},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if source, err := NewCatalogSource(config, tc.catalog, tc.entities, authority, nil, nil); source != nil || !errors.Is(err, ErrProjectionUnavailable) {
				t.Fatalf("accepted a missing or different subject inventory: %v", err)
			}
		})
	}
	config.ProfileDigest = "invalid"
	if source, err := NewCatalogSource(config, empty, emptyEntities, authority, nil, nil); source != nil || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("accepted a closed inventory without a scoped profile: %v", err)
	}
}

func TestReconcileClosedCatalogRequiresLiveNativeProfile(t *testing.T) {
	config := catalogFixtureConfig()
	authority := catalogCandidateReader(func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		t.Fatal("closed catalog requested an unenrolled candidate")
		return nil, nil
	})
	catalog, err := NewCatalogSource(config, Catalog{Version: 1, Subjects: []CatalogSubject{}}, map[string]string{}, authority, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	journal := &reconcileTestJournal{}
	native := &closedCatalogNative{}
	writer, err := NewReconciler(config, journal, native, catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ReconcileCatalog(t.Context(), catalog); err != nil || native.profileChecks != 1 {
		t.Fatalf("explicit empty inventory did not check the live profile: %v, checks %d", err, native.profileChecks)
	}
	native.profileErr = errors.New("OpenBao profile drift")
	if err := writer.ReconcileCatalog(t.Context(), catalog); !errors.Is(err, native.profileErr) || native.profileChecks != 2 {
		t.Fatalf("empty reconciliation accepted an unavailable profile: %v, checks %d", err, native.profileChecks)
	}
	if err := writer.ReconcileCatalog(t.Context(), &CatalogSource{}); !errors.Is(err, ErrProjectionUnavailable) || native.profileChecks != 2 {
		t.Fatalf("untrusted empty catalog reached the native profile: %v, checks %d", err, native.profileChecks)
	}
	other := *catalog
	if err := writer.ReconcileCatalog(t.Context(), &other); !errors.Is(err, ErrProjectionUnavailable) || native.profileChecks != 2 {
		t.Fatalf("another empty catalog reached the native profile: %v, checks %d", err, native.profileChecks)
	}
	if journal.pending || journal.revision != (Revision{}) || len(native.writes) != 0 {
		t.Fatal("closed inventory created a projection")
	}
}

type closedCatalogNative struct {
	reconcileTestVault
	profileChecks int
	profileErr    error
}

func (n *closedCatalogNative) VerifyProfile(context.Context) error {
	n.profileChecks++
	return n.profileErr
}

func TestCatalogReconcilesNewPendingIntentThroughExactCandidateChecks(t *testing.T) {
	const entity = "fixture-entity"
	config := catalogFixtureConfig()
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
			return &vaultgrant.ProjectionCandidate{Scope: static, ACL: catalogFixtureACL(config.Endpoint.KVMount, static)}, nil
		case write, recovery:
			if fail && request.Scope == recovery {
				return nil, errors.New("IAM unavailable")
			}
			if revoke {
				return nil, nil
			}
			return &vaultgrant.ProjectionCandidate{Scope: request.Scope,
				ACL: catalogFixtureACL(config.Endpoint.KVMount, request.Scope)}, nil
		default:
			t.Fatalf("foreign candidate reached IAM: %+v", request.Scope)
			return nil, nil
		}
	})
	source, err := NewCatalogSource(config, catalog, map[string]string{enrollment.SubjectID: entity}, exact, discovery, nil)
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
	if source, err := NewCatalogSource(config, catalog, map[string]string{enrollment.SubjectID: entity}, exact, discovery, nil); source != nil ||
		!errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("catalog enrolled a foreign subject: %+v, %v", source, err)
	}
}

func TestCatalogReconcilesNewPublishedVersionsOnlyFromACompleteEpoch(t *testing.T) {
	const configID, secretID = "icf-0123456789abcdefg", "ise-0123456789abcdefg"
	config := catalogFixtureConfig()
	enrollment := vaultgrant.ProjectionIntentEnrollment{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh", SubjectID: "user:alice", PrimaryClientID: "api"}
	first := vaultgrant.PublishedProjectionPage{Epoch: "9", VaultClientID: "vault-client"}
	for version := 1; version <= store.MaxVaultPublishedProjectionPage; version++ {
		first.Versions = append(first.Versions, vaultgrant.PublishedProjectionVersion{Kind: "config", ResourceID: configID, Version: strconv.Itoa(version)})
	}
	head := strconv.Itoa(store.MaxVaultPublishedProjectionPage + 1)
	first.Next = &vaultgrant.PublishedProjectionCursor{Epoch: first.Epoch, Kind: "config", ResourceID: configID,
		Version: strconv.Itoa(store.MaxVaultPublishedProjectionPage)}
	second := vaultgrant.PublishedProjectionPage{Epoch: first.Epoch, VaultClientID: first.VaultClientID,
		Versions: []vaultgrant.PublishedProjectionVersion{
			{Kind: "config", ResourceID: configID, Version: head, Head: true},
			{Kind: "secret", ResourceID: secretID, Version: "8", Head: true},
		}}
	var stale bool
	var pageReads int
	publication := publishedCatalogReader(func(_ context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
		pageReads++
		if q.Scope != enrollment || q.InstallationID != config.InstallationID || q.ProfileDigest != config.ProfileDigest ||
			!jwsv1.ValidJTI(q.AttemptID) {
			t.Fatalf("changed published inventory enrollment: %+v", q)
		}
		if q.EpochOnly {
			return &vaultgrant.PublishedProjectionPage{Epoch: first.Epoch, VaultClientID: first.VaultClientID,
				Versions: []vaultgrant.PublishedProjectionVersion{}}, nil
		}
		if q.After == nil {
			return &first, nil
		}
		if *q.After != *first.Next {
			t.Fatalf("changed continuation: %+v", q.After)
		}
		if stale {
			return nil, vaultgrant.ErrPublishedProjectionStale
		}
		return &second, nil
	})
	var readSelectors []vaultgrant.ProjectionCandidateSelector
	var referenceChecks int
	candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		if q.Scope.SubjectID != enrollment.SubjectID || q.Scope.ClientID != first.VaultClientID {
			t.Fatalf("changed selector identity: %+v", q.Scope)
		}
		if q.Scope.Purpose == vaultkv.PurposeRead {
			readSelectors = append(readSelectors, q.Scope)
		} else {
			switch q.Scope.RPC {
			case ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName:
				referenceChecks++
			default:
				t.Fatalf("unexpected reference RPC: %s", q.Scope.RPC)
			}
		}
		return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
	})
	catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: enrollment.SubjectID,
		Candidates: []vaultgrant.ProjectionCandidateSelector{}, PublishedEnrollments: []vaultgrant.ProjectionIntentEnrollment{enrollment}}}}
	source, err := NewCatalogSource(config, catalog, map[string]string{enrollment.SubjectID: "entity"}, candidates, nil, publication)
	if err != nil {
		t.Fatal(err)
	}
	key := source.Keys()[0]
	desired, err := source.ReadDesired(t.Context(), key)
	if err != nil || pageReads != 3 || len(readSelectors) != 2 || readSelectors[0].ResourceID != configID ||
		readSelectors[0].ResourceVersion != head || readSelectors[1].ResourceID != secretID || readSelectors[1].ResourceVersion != "8" ||
		referenceChecks != 2*(store.MaxVaultPublishedProjectionPage+2) || len(desired.Rules) != referenceChecks+len(readSelectors) {
		t.Fatalf("desired published projection did not cover the exact versions: %+v, %v", desired.Key, err)
	}
	stale = true
	if desired, err := source.ReadDesired(t.Context(), key); desired.Key != (ProjectionKey{}) ||
		len(desired.Rules) != 0 || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("epoch movement left a partial desired projection: %+v, %v", desired, err)
	}
}

func TestCatalogConfirmsPublishedEpochsAfterAllExactChecks(t *testing.T) {
	const firstEnv = "ien-123456789abcdefgh"
	const secondEnv = "ien-923456789abcdefgh"
	const configID = "icf-0123456789abcdefg"
	for _, tc := range []struct {
		name, firstEpoch, changeDuring, changedEpoch string
		withSecond                                   bool
	}{
		{name: "head moved during the final page", firstEpoch: "7", changeDuring: firstEnv, changedEpoch: "8"},
		{name: "first enrollment moved during the second", firstEpoch: "7", changeDuring: secondEnv, changedEpoch: "8", withSecond: true},
		{name: "absent enrollment appeared", changeDuring: secondEnv, changedEpoch: "0", withSecond: true},
		{name: "present enrollment disappeared", firstEpoch: "7", changeDuring: firstEnv},
		{name: "stable absence and head", withSecond: true},
		{name: "both present and stable", firstEpoch: "7", withSecond: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := catalogFixtureConfig()
			first := vaultgrant.ProjectionIntentEnrollment{AccountID: "account-a", ProjectID: "project-a",
				ApplicationID: "iap-0123456789abcdefg", EnvironmentID: firstEnv, SubjectID: "user:alice", PrimaryClientID: "api"}
			enrollments := []vaultgrant.ProjectionIntentEnrollment{first}
			epochs := map[string]string{firstEnv: tc.firstEpoch}
			var wantExactReads int
			if tc.firstEpoch != "" {
				wantExactReads += 3
			}
			if tc.withSecond {
				second := first
				second.EnvironmentID = secondEnv
				enrollments = append(enrollments, second)
				epochs[secondEnv] = "3"
				wantExactReads += 3
			}
			var exactReads int
			var confirmed []string
			published := publishedCatalogReader(func(_ context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
				if q.After != nil || !jwsv1.ValidJTI(q.AttemptID) {
					t.Fatalf("unexpected published request: %+v", q)
				}
				environment := q.Scope.EnvironmentID
				if q.EpochOnly {
					if exactReads != wantExactReads {
						t.Fatalf("confirmed epoch before all exact checks: %d of %d", exactReads, wantExactReads)
					}
					confirmed = append(confirmed, environment)
				}
				epoch := epochs[environment]
				if epoch == "" {
					return nil, nil
				}
				page := &vaultgrant.PublishedProjectionPage{Epoch: epoch, VaultClientID: "vault-client",
					Versions: []vaultgrant.PublishedProjectionVersion{}}
				if !q.EpochOnly {
					page.Versions = append(page.Versions, vaultgrant.PublishedProjectionVersion{
						Kind: "config", ResourceID: configID, Version: "1", Head: true})
				}
				return page, nil
			})
			candidates := catalogCandidateReader(func(_ context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
				exactReads++
				if q.Scope.EnvironmentID == tc.changeDuring && q.Scope.Purpose == vaultkv.PurposeRead {
					epochs[firstEnv] = tc.changedEpoch
				}
				return &vaultgrant.ProjectionCandidate{Scope: q.Scope, ACL: catalogFixtureACL(config.Endpoint.KVMount, q.Scope)}, nil
			})
			catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: first.SubjectID,
				Candidates: []vaultgrant.ProjectionCandidateSelector{}, PublishedEnrollments: enrollments}}}
			source, err := NewCatalogSource(config, catalog, map[string]string{first.SubjectID: "entity"}, candidates, nil, published)
			if err != nil {
				t.Fatal(err)
			}
			desired, err := source.ReadDesired(t.Context(), source.Keys()[0])
			if tc.changeDuring != "" {
				if !errors.Is(err, ErrProjectionUnavailable) || desired.Key != (ProjectionKey{}) || len(desired.Rules) != 0 ||
					!slices.Equal(confirmed, []string{firstEnv}) {
					t.Fatalf("unstable inventory returned a projection: %+v, %v, observed %v", desired, err, confirmed)
				}
				return
			}
			if err != nil || len(desired.Rules) != wantExactReads || !slices.Equal(confirmed, []string{firstEnv, secondEnv}) {
				t.Fatalf("stable inventories lost authorization: %+v, %v, observed %v", desired, err, confirmed)
			}
		})
	}
}

func TestCatalogRejectsCandidateOutsidePrimaryKVMount(t *testing.T) {
	config := catalogFixtureConfig()
	selector := vaultgrant.ProjectionCandidateSelector{
		AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-0123456789abcdefg",
		EnvironmentID: "ien-123456789abcdefgh", SubjectID: "user:alice", ClientID: "vault-client",
		Kind: "config", ResourceID: "icf-0123456789abcdefg", ResourceVersion: "1",
		Purpose: vaultkv.PurposeRead, RPC: ioriv1.ConfigService_Get_FullMethodName,
	}
	catalog := Catalog{Version: 1, Subjects: []CatalogSubject{{SubjectID: selector.SubjectID,
		Candidates: []vaultgrant.ProjectionCandidateSelector{selector}}}}
	mount := config.Endpoint.KVMount
	authority := catalogCandidateReader(func(_ context.Context, request vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
		return &vaultgrant.ProjectionCandidate{Scope: request.Scope, ACL: catalogFixtureACL(mount, request.Scope)}, nil
	})
	source, err := NewCatalogSource(config, catalog, map[string]string{selector.SubjectID: "entity"}, authority, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := source.Keys()[0]
	if allowed, err := source.ReadDesired(t.Context(), key); err != nil || len(allowed.Rules) != 1 {
		t.Fatalf("primary KV rule = %+v, %v", allowed, err)
	}
	mount = "database/team"
	if declined, err := source.ReadDesired(t.Context(), key); !errors.Is(err, ErrProjectionUnavailable) ||
		declined.Key != (ProjectionKey{}) || len(declined.Rules) != 0 {
		t.Fatalf("external database mount entered ordinary Vault ACL: %+v, %v", declined, err)
	}
}

func catalogFixtureConfig() Config {
	return Config{InstallationID: "fixture", ProfileDigest: "sha256:" + strings.Repeat("5", 64),
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "secret/iori", AuthMode: vaultkv.AuthProtectedOAuth}}
}

func catalogFixtureACL(mount string, selector vaultgrant.ProjectionCandidateSelector) vaultgrant.ACLProfile {
	endpoint, capability := "data", "read"
	switch selector.Purpose {
	case vaultkv.PurposeWrite:
		capability = "create"
	case vaultkv.PurposeRecover, vaultkv.PurposeReference:
		endpoint = "subkeys"
	}
	return vaultgrant.ACLProfile{Capability: capability, Path: strings.Join([]string{
		mount, endpoint, selector.AccountID, selector.ProjectID, selector.EnvironmentID, selector.Kind, selector.ResourceID, selector.ResourceVersion,
	}, "/")}
}

type publishedCatalogReader func(context.Context, vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error)

func (f publishedCatalogReader) ReadPublishedVersions(ctx context.Context, q vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
	return f(ctx, q)
}

type pendingCatalogReader func(context.Context, vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error)

func (f pendingCatalogReader) ReadPendingCandidates(ctx context.Context, q vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
	return f(ctx, q)
}

type catalogCandidateReader func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error)

func (f catalogCandidateReader) ReadCandidate(ctx context.Context, q vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
	return f(ctx, q)
}

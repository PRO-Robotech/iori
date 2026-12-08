// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func testLegacyTrustedBuildTransition(t *testing.T, repo *Store, admin, runtime *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	address := Address{"fixture-account", "legacy-project", "legacy-app", "legacy-trusted-build"}
	policy := TrustedBuildPolicy{ID: "trusted", Revision: "p1"}
	const changePolicy = `UPDATE iori.environments SET trusted_build_policy_id = '', trusted_build_policy_revision = ''
		WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`
	if _, err := admin.Exec(ctx, changePolicy, address.args()...); !trustedBuildDatabaseError(err, "23514", "trusted_build_transition_required") {
		t.Fatalf("direct operator SQL changed the active policy: %v", err)
	}

	request := ReplaceRequest{Address: address, ExpectedPlatforms: []string{"linux/amd64"}, ExpectedTrustedBuild: policy,
		ExpectedTrustedBuildGeneration: 1, SubjectID: "user:fixture", SubjectKind: "user", ClientID: "fixture-client",
		OwnerAccountID: address.AccountID, Key: "legacy-protected-spec",
		OperationID: "legacy-protected-spec-operation", RequestID: "legacy-protected-spec-request"}
	snapshot := &Snapshot{NormalizationVersion: 1, Digest: "sha256:" + strings.Repeat("a", 64),
		Spec: []byte(`{"components":[]}`), ComponentFingerprints: map[string]string{}}
	hash := sha256.Sum256(snapshot.Spec)
	decision := Decision{Snapshot: snapshot, RequestHash: hash[:], RuleVersion: 1, TrustedBuildUsableUntil: time.Now().Add(time.Minute)}
	saved, err := repo.Replace(ctx, request, func(*Snapshot, *Receipt) (Decision, error) { return decision, nil })
	if err != nil || saved == nil || saved.Revision != 1 {
		t.Fatalf("seed protected declaration receipt: %+v (%v)", saved, err)
	}

	assign := func(request AssignmentRequest) *Receipt {
		t.Helper()
		receipt, err := repo.RequestAssignment(ctx, request)
		if err != nil || receipt == nil || receipt.AssignmentGeneration != request.ExpectedGeneration+1 {
			t.Fatalf("request generation %d: %+v (%v)", request.ExpectedGeneration+1, receipt, err)
		}
		return receipt
	}
	first := assignmentFixtureRequest(address, "controller-a", "legacy-protected-controller", 0)
	first.ExpectedRevision = 1
	barrier := barrierFixtureRequest(first, assign(first))
	barrier.ExpectedRevision = 1
	if accepted, err := repo.ActivateAssignment(ctx, barrier); err != nil || accepted == nil {
		t.Fatalf("ordinary assignment barrier: %+v (%v)", accepted, err)
	}
	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || state.TrustedBuild.Mode != "closed" || state.TrustedBuild.Policy != policy ||
		state.TrustedBuild.Generation != 1 || state.TrustedBuild.Digest != "" || state.TrustedBuild.TransitionOpen {
		t.Fatalf("migrated protected policy must project closed before staging: %+v (%v)", state.TrustedBuild, err)
	}

	const stage = `SELECT iori.stage_trusted_build_transition($1,$2,$3,$4,'trusted','p1','',1,1,$5,'','','')`
	if _, err := runtime.Exec(ctx, stage, append(address.args(), 1)...); !trustedBuildDatabaseError(err, "42501", "") {
		t.Fatalf("runtime could stage a policy transition: %v", err)
	}
	if _, err := admin.Exec(ctx, stage, append(address.args(), 0)...); !trustedBuildDatabaseError(err, "23514", "trusted_build_transition_basis") {
		t.Fatalf("stale desired revision was staged: %v", err)
	}
	var stagedAt time.Time
	if err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE iori_owner;`); err != nil {
			return err
		}
		unrelated := Address{"unrelated-account", "unrelated-project", "unrelated-app", "unrelated-env"}
		if err := scopeTransaction(ctx, tx, unrelated); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, stage, append(address.args(), 1)...).Scan(&stagedAt); err != nil {
			return err
		}
		var account, project string
		if err := tx.QueryRow(ctx, `SELECT current_setting('iori.account_id'), current_setting('iori.project_id')`).
			Scan(&account, &project); err != nil {
			return err
		}
		if account != unrelated.AccountID || project != unrelated.ProjectID {
			t.Fatalf("staging changed caller scope: %q/%q", account, project)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []Address{address, {"fixture-account", "legacy-project", "legacy-app", "legacy-environment"}} {
		err := repo.protected(ctx, scope, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
			var rows int
			if err := tx.QueryRow(ctx, `SELECT count(expected_policy_generation) FROM iori.trusted_build_transitions`).Scan(&rows); err != nil {
				return false, err
			}
			want := 0
			if scope == address {
				want = 1
			}
			if rows != want {
				t.Fatalf("transition visibility for %s = %d, want %d", scope.EnvironmentID, rows, want)
			}
			return false, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	next := request
	next.Key, next.OperationID = "legacy-protected-new", "legacy-protected-new-operation"
	if got, err := repo.Replace(ctx, next, func(*Snapshot, *Receipt) (Decision, error) {
		t.Fatal("new ReplaceSpec reached its decision during a staged transition")
		return Decision{}, nil
	}); got != nil || !errors.Is(err, ErrTrustedBuildTransition) {
		t.Fatalf("new ReplaceSpec did not fail closed: %+v (%v)", got, err)
	}
	replayed, err := repo.Replace(ctx, request, func(_ *Snapshot, existing *Receipt) (Decision, error) {
		if existing == nil || existing.ID != saved.ID {
			t.Fatalf("exact replay did not find %s: %+v", saved.ID, existing)
		}
		return Decision{}, nil
	})
	if err != nil || replayed == nil || replayed.ID != saved.ID {
		t.Fatalf("replay after freeze: %+v (%v)", replayed, err)
	}

	for _, test := range []struct {
		isolation  pgx.TxIsoLevel
		code       string
		constraint string
	}{
		{pgx.ReadCommitted, "23514", "trusted_build_transition_open"},
		{pgx.RepeatableRead, "25000", ""},
	} {
		err := repo.protected(ctx, address, test.isolation, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			// An older server that skips the Go guard cannot commit even a no-op receipt.
			current, err := readCurrent(ctx, tx, address)
			if err != nil {
				return false, err
			}
			decision.ExpectedRevision = 1
			if err := bindManifestEvidence(ctx, tx, next, decision.TrustedBuildUsableUntil); err != nil {
				return false, err
			}
			_, err = save(ctx, tx, next, current, decision)
			return true, err
		})
		if !trustedBuildDatabaseError(err, test.code, test.constraint) {
			t.Fatalf("SQL receipt bypassed the declaration freeze at %s: %v", test.isolation, err)
		}
	}

	successor := assignmentFixtureRequest(address, "controller-a", "legacy-protected-successor", 1)
	successor.ExpectedRevision = 1
	incomplete := successor
	incomplete.Targets, incomplete.TargetsDigest, _ = CanonicalFenceTargets(successor.Targets[1:])
	if got, err := repo.RequestAssignment(ctx, incomplete); got != nil || !errors.Is(err, ErrAssignmentConflict) {
		t.Fatalf("assignment with one omitted predecessor owner advanced: %+v (%v)", got, err)
	}
	pending := assign(successor)
	var sameStage time.Time
	if err := admin.QueryRow(ctx, stage, append(address.args(), 1)...).Scan(&sameStage); err != nil || !sameStage.Equal(stagedAt) {
		t.Fatalf("staging replay after bind changed the intent: %v (%v)", sameStage, err)
	}

	nextBarrier := barrierFixtureRequest(successor, pending)
	nextBarrier.ExpectedRevision = 1
	for index := range nextBarrier.Evidence {
		nextBarrier.Evidence[index].Issuer = "fixture-next-issuer"
	}
	if got, err := repo.ActivateAssignment(ctx, nextBarrier); got != nil || !errors.Is(err, ErrTrustedBuildOwnerFences) {
		t.Fatalf("old proof activated the base profile: %+v (%v)", got, err)
	}
	state, err = repo.ReadAssignment(ctx, address)
	if err != nil || state.Current == nil || state.Current.Revision != 1 || state.Latest == nil || state.Latest.Generation != 2 ||
		state.Active == nil || state.Active.Generation != 1 || state.TrustedBuild.Policy != policy ||
		state.TrustedBuild.Generation != 1 || !state.TrustedBuild.TransitionOpen || state.TrustedBuild.Mode != "closed" {
		t.Fatalf("rejected downgrade changed the active policy, assignment or declaration: %+v (%v)", state, err)
	}
}

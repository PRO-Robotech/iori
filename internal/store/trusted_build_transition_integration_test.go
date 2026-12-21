// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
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

func testTrustedBuildOwnerFences(t *testing.T, repo *Store, cluster, admin, runtime *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	// This vector is also checked by TestTrustedBuildTransitionDigest in
	// fenceproof. Its int64 coordinates exceed the exact JSON number range.
	const vector = `SELECT iori.trusted_build_transition_digest(
		'install-a', pg_catalog.jsonb_populate_record(NULL::iori.trusted_build_transitions, '{
			"account_id":"acc_fixture","project_id":"prj_fixture",
			"application_id":"iap-00000000000000001","environment_id":"ien-00000000000000001",
			"expected_policy_generation":9007199254740993,"expected_policy_id":"builder","expected_policy_revision":"p1",
			"expected_policy_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111",
			"expected_assignment_generation":9007199254740995,"expected_controller":"controller-a","expected_revision":9007199254740997,
			"new_policy_id":"builder","new_policy_revision":"p2",
			"new_policy_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222",
			"successor_generation":9007199254740996,"assignment_operation_id":"ior-00000000000000001",
			"targets_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}'))`
	var digest string
	if err := admin.QueryRow(ctx, vector).Scan(&digest); err != nil ||
		digest != "sha256:e6dadca2e9facd5bd51913018aca865116b855f9f8da1316a412093447de98ae" {
		t.Fatalf("SQL transition JCS vector = %q (%v)", digest, err)
	}

	const verifier = "iori_trusted_build_report_fixture"
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_trusted_build_report_fixture LOGIN;
		GRANT iori_runtime, iori_barrier_verifier TO iori_trusted_build_report_fixture`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_trusted_build_report_fixture`); err != nil {
			t.Errorf("remove trusted-build report login: %v", err)
		}
	})
	config := runtime.Config().ConnConfig
	reports := reservationFixturePool(t, config.Host, verifier, config.Database)
	verifiedRepo, err := New(reports, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		pool     *pgxpool.Pool
		required bool
		want     bool
	}{
		{runtime, false, true}, {runtime, true, false},
		{reports, false, false}, {reports, true, true},
	} {
		if _, _, err := ObserveRuntimeLogin(ctx, admin, config.Database, test.pool.Config().ConnConfig.User, test.required); (err == nil) != test.want {
			t.Fatalf("role check for %s with required=%t: %v", test.pool.Config().ConnConfig.User, test.required, err)
		}
	}
	if _, err := runtime.Exec(ctx, `SET ROLE iori_barrier_verifier`); !trustedBuildDatabaseError(err, "42501", "") {
		t.Fatalf("ordinary login adopted the verifier role: %v", err)
	}

	address := Address{"acc_cutover", "prj_cutover", "iap-00000000000000001", "ien-00000000000000001"}
	reservationFixtureExec(t, admin, `
		INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ('acc_cutover','prj_cutover','iap-00000000000000001','cutover-application',true);
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ('acc_cutover','prj_cutover','iap-00000000000000001','ien-00000000000000001','cutover-environment',true)`)
	assign := func(request AssignmentRequest) *Receipt {
		t.Helper()
		pending, err := repo.RequestAssignment(ctx, request)
		if err != nil || pending == nil {
			t.Fatalf("request assignment: %+v (%v)", pending, err)
		}
		return pending
	}
	first := assignmentFixtureRequest(address, "controller-a", "cutover-first", 0)
	first.Targets, first.TargetsDigest, _ = CanonicalFenceTargets(append(first.Targets, FenceTarget{Kind: "routes", TargetID: "fixture-owner-route"}))
	firstBarrier := barrierFixtureRequest(first, assign(first))
	// The proof replay index is shared with earlier subtests in this database.
	// Use this installation's issuer and keep the physical JTIs stable across
	// the two attestation types to exercise the independent replay namespaces.
	const issuer = "fixture-cutover-issuer"
	for index := range firstBarrier.Evidence {
		firstBarrier.Evidence[index].Issuer = issuer
	}
	if receipt, err := repo.ActivateAssignment(ctx, firstBarrier); err != nil || receipt == nil {
		t.Fatalf("ordinary barrier: %+v (%v)", receipt, err)
	}

	policyDigest := "sha256:" + strings.Repeat("b", 64)
	const stage = `SELECT iori.stage_trusted_build_transition($1,$2,$3,$4,'','','',0,1,0,'builder','p1',$5)`
	if _, err := admin.Exec(ctx, stage, append(address.args(), policyDigest)...); err != nil {
		t.Fatal(err)
	}
	successor := assignmentFixtureRequest(address, "controller-a", "cutover-successor", 1)
	successor.Targets, successor.TargetsDigest = first.Targets, first.TargetsDigest
	request := barrierFixtureRequest(successor, assign(successor))
	const installation = "install-a"
	request.TransitionInstallationID = installation
	request.TransitionBundleDigest = "sha256:" + strings.Repeat("c", 64)
	const boundDigest = `SELECT iori.trusted_build_transition_digest($5, t)
		FROM iori.trusted_build_transitions AS t
		WHERE (t.account_id,t.project_id,t.application_id,t.environment_id) = ($1,$2,$3,$4)`
	if err := admin.QueryRow(ctx, boundDigest, append(address.args(), installation)...).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	for index := range request.Evidence {
		proof := &request.Evidence[index]
		proof.Issuer = issuer
		switch proof.Kind {
		case "routes":
			proof.ProofType = "iori-fence+jwt"
			proof.JTI = "00000000-0000-4000-8000-000000000900"
		default:
			// Each physical owner reuses its v1 proof ID in the v2 namespace.
			proof.ProofType = "iori-trusted-build-transition+jwt"
			proof.TransitionDigest = digest
		}
	}

	// Call the legacy SQL entrypoint directly with an exact forged envelope.
	// The report fixture below represents the trusted Go signature verifier.
	err = pgx.BeginFunc(ctx, runtime, func(tx pgx.Tx) error {
		if err := scopeTransaction(ctx, tx, address); err != nil {
			return err
		}
		archive := transitionBarrierEvidence{InstallationID: installation, BundleDigest: request.TransitionBundleDigest,
			Proofs: make([]barrierEvidenceRecord, len(request.Evidence))}
		for index, proof := range request.Evidence {
			archive.Proofs[index] = barrierEvidenceRecord{
				BarrierEvidence: proof, ClaimsDigest: hex.EncodeToString(proof.ClaimsDigest[:]),
				IssuedEpoch: proof.IssuedAt.Unix(), ExpiresEpoch: proof.ExpiresAt.Unix(),
			}
		}
		const activate = `SELECT iori.activate_assignment_barrier($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`
		args := append(address.args(), request.ControllerSubjectID, request.Generation, request.ExpectedRevision,
			request.TargetsDigest, request.ObservedAt.Unix(), request.ObservedAt.Nanosecond(), archive,
			request.Receipt.ID, request.Receipt.SubjectID, request.Receipt.ClientID, address.AccountID,
			request.Receipt.Key, request.Receipt.RequestHash, request.Receipt.RuleVersion, request.RequestID)
		var operation string
		return tx.QueryRow(ctx, activate, args...).Scan(&operation)
	})
	if !trustedBuildDatabaseError(err, "23514", "trusted_build_owner_fences_required") {
		t.Fatalf("direct runtime SQL unexpectedly reached transition activation: %v", err)
	}

	for _, test := range []struct {
		name string
		edit func(*BarrierRequest)
	}{
		{"another_installation", func(r *BarrierRequest) { r.TransitionInstallationID = "install-b" }},
		{"invalid_bundle", func(r *BarrierRequest) { r.TransitionBundleDigest = "" }},
		{"wrong_transition_digest", func(r *BarrierRequest) {
			r.Evidence[0].TransitionDigest = "sha256:" + strings.Repeat("f", 64)
		}},
		{"legacy_physical_owner", func(r *BarrierRequest) {
			r.Evidence[0].ProofType = "iori-fence+jwt"
			r.Evidence[0].TransitionDigest = ""
			r.Evidence[0].JTI = "00000000-0000-4000-8000-000000000901"
		}},
		{"replayed_route_proof", func(r *BarrierRequest) {
			r.Evidence[1].JTI = firstBarrier.Evidence[1].JTI
		}},
		{"route_transition_proof", func(r *BarrierRequest) {
			r.Evidence[1].ProofType = "iori-trusted-build-transition+jwt"
			r.Evidence[1].TransitionDigest = digest
		}},
		{"expired_proof", func(r *BarrierRequest) {
			r.Evidence[0].IssuedAt = r.ObservedAt.Truncate(time.Second).Add(-4 * time.Second)
			r.Evidence[0].ExpiresAt = r.Evidence[0].IssuedAt.Add(time.Second)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := request
			bad.Evidence = slices.Clone(request.Evidence)
			test.edit(&bad)
			if receipt, err := verifiedRepo.ActivateAssignment(t.Context(), bad); receipt != nil || !errors.Is(err, ErrBarrierEvidenceInvalid) {
				t.Fatalf("invalid transition evidence: %+v (%v)", receipt, err)
			}
		})
	}

	state, err := repo.ReadAssignment(ctx, address)
	if err != nil || !state.TrustedBuild.TransitionOpen || state.TrustedBuild.Mode != "closed" ||
		state.TrustedBuild.Generation != 0 || state.Active == nil || state.Active.Generation != 1 {
		t.Fatalf("rejected reports changed the predecessor: %+v (%v)", state, err)
	}
	accepted, err := verifiedRepo.ActivateAssignment(ctx, request)
	if err != nil || accepted == nil || accepted.ID != request.Receipt.ID || accepted.Result != ResultActivated {
		t.Fatalf("verified report: %+v (%v)", accepted, err)
	}
	state, err = repo.ReadAssignment(ctx, address)
	pin := state.TrustedBuild.Activation
	if err != nil || state.TrustedBuild.TransitionOpen || state.TrustedBuild.Mode != "trusted" ||
		state.TrustedBuild.Digest != policyDigest || state.TrustedBuild.Generation != 1 ||
		state.Active == nil || state.Active.Generation != 2 || pin == nil || pin.OperationID != accepted.ID ||
		pin.BundleDigest != request.TransitionBundleDigest || pin.ExpiresEpoch != request.Evidence[0].ExpiresAt.Unix() {
		t.Fatalf("accepted report did not publish the successor: %+v (%v)", state, err)
	}
	if _, err := runtime.Exec(ctx, `SELECT evidence FROM iori.assignment_activations LIMIT 0`); !trustedBuildDatabaseError(err, "42501", "") {
		t.Fatalf("runtime can read original attestation bodies: %v", err)
	}
	const archived = `SELECT
		(SELECT count(*) FROM iori.fence_proofs WHERE environment_id = $1 AND generation = 2 AND proof_type = 'iori-trusted-build-transition+jwt'),
		(SELECT count(*) FROM iori.fence_proofs WHERE environment_id = $1 AND generation = 2 AND proof_type = 'iori-fence+jwt'),
		(SELECT count(*) FROM iori.audit_events WHERE environment_id = $1 AND operation_id = $2)`
	var physical, ordinary, audits int
	if err := admin.QueryRow(ctx, archived, address.EnvironmentID, accepted.ID).Scan(&physical, &ordinary, &audits); err != nil ||
		physical != 2 || ordinary != 1 || audits != 1 {
		t.Fatalf("committed proof and audit counts = %d/%d/%d (%v)", physical, ordinary, audits, err)
	}
	replay := request
	replay.TransitionInstallationID, replay.TransitionBundleDigest, replay.Evidence = "", "", nil
	replay.Receipt.Key = "cutover-replay-alias"
	if receipt, err := repo.FindBarrierReceipt(ctx, replay); err != nil || receipt == nil || receipt.ID != accepted.ID {
		t.Fatalf("exact replay as ordinary login did not recover the transition receipt: %+v (%v)", receipt, err)
	}

	t.Run("bind the published policy digest at declaration commit", func(t *testing.T) {
		testPublishedDeclarationPolicyDigest(t, repo, address, policyDigest)
	})
}

func testPublishedDeclarationPolicyDigest(t *testing.T, repo *Store, address Address, policyDigest string) {
	t.Helper()
	ctx := t.Context()
	env, err := repo.GetEnvironment(ctx, address.EnvironmentID)
	if err != nil || env.Address != address || env.TrustedBuildPolicyDigest != policyDigest {
		t.Fatalf("locate published Environment policy digest: %+v (%v)", env, err)
	}
	snapshot := &Snapshot{NormalizationVersion: 1, Digest: "sha256:" + strings.Repeat("d", 64),
		Spec: []byte(`{"components":[]}`), ComponentFingerprints: map[string]string{}}
	hash := sha256.Sum256(snapshot.Spec)
	decision := Decision{Snapshot: snapshot, RequestHash: hash[:], RuleVersion: 1, TrustedBuildUsableUntil: time.Now().Add(time.Minute)}
	request := ReplaceRequest{Address: address, SubjectID: "fixture-user", SubjectKind: "user", ClientID: "fixture-client",
		OwnerAccountID: address.AccountID, ExpectedPlatforms: env.Platforms, ExpectedTrustedBuild: env.TrustedBuild,
		ExpectedTrustedBuildGeneration: env.TrustedBuildGeneration}
	for _, attempt := range []struct{ key, digest string }{
		{"missing-policy-digest", ""},
		{"different-policy-digest", "sha256:" + strings.Repeat("e", 64)},
	} {
		request.Key, request.OperationID, request.RequestID = attempt.key, "operation-"+attempt.key, "request-"+attempt.key
		request.ExpectedTrustedBuildPolicyDigest = attempt.digest
		err := repo.protected(ctx, address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
			if _, err := tx.Exec(ctx, `SELECT confirmed FROM iori.lock_environment($1, $2, $3, $4)`, address.args()...); err != nil {
				return false, err
			}
			if err := bindManifestEvidence(ctx, tx, request, decision.TrustedBuildUsableUntil); err != nil {
				return false, err
			}
			_, err := save(ctx, tx, request, nil, decision)
			return true, err
		})
		if !trustedBuildDatabaseError(err, "23514", "trusted_build_policy_current") {
			t.Fatalf("commit with %s returned %v", attempt.key, err)
		}
		if got, err := repo.GetCurrent(ctx, address); err != nil || got != nil {
			t.Fatalf("a rejected commit changed the declaration: %+v (%v)", got, err)
		}
	}
	request.Key, request.OperationID, request.RequestID = "current-policy-digest", "operation-current-policy-digest", "request-current-policy-digest"
	request.ExpectedTrustedBuildPolicyDigest = policyDigest
	receipt, err := repo.Replace(ctx, request, func(*Snapshot, *Receipt) (Decision, error) { return decision, nil })
	if err != nil || receipt == nil || receipt.Result != ResultSaved || receipt.Revision != 1 {
		t.Fatalf("current policy digest did not publish the first revision: %+v (%v)", receipt, err)
	}
	got, current, err := repo.ReadEnvironment(ctx, address)
	if err != nil || got.TrustedBuildPolicyDigest != policyDigest || current == nil || current.Revision != receipt.Revision {
		t.Fatalf("read exact published Environment and declaration: %+v %+v (%v)", got, current, err)
	}
}

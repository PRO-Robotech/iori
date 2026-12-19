// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

//go:embed effects.sql
var effectsSQL string

func TestDatabaseOrderBindingClaimConstraintsPostgres(t *testing.T) {
	ctx := t.Context()
	owner, _, verifiers, _, _ := effectFenceFixture(t)
	operatorConfig := owner.pool.Config()
	operatorConfig.ConnConfig.User = "iori_dl01_admin"
	operatorConfig.AfterConnect = nil
	operator, err := pgxpool.NewWithConfig(ctx, operatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(operator.Close)
	execute := func(statement string) {
		t.Helper()
		if _, err := operator.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if gate, err := OpenEffectFence(ctx, owner, verifiers); gate == nil || err != nil {
		t.Fatalf("installed claim constraints rejected: %v", err)
	}

	execute(`ALTER TABLE iori_db_order.effect_binding_claims DROP CONSTRAINT effect_binding_claims_installation_id_request_id_key`)
	if gate, err := OpenEffectFence(ctx, owner, verifiers); gate != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("opened with no installation-wide request constraint: %v", err)
	}
	execute(`ALTER TABLE iori_db_order.effect_binding_claims ADD UNIQUE (installation_id, request_id)`)
	if gate, err := OpenEffectFence(ctx, owner, verifiers); gate == nil || err != nil {
		t.Fatalf("restored claim constraints rejected: %v", err)
	}

	execute(`ALTER TABLE iori_db_order.effect_binding_claims
		DROP CONSTRAINT effect_binding_claims_installation_id_permit_id_key,
		ADD UNIQUE (installation_id, permit_id) DEFERRABLE INITIALLY IMMEDIATE`)
	if gate, err := OpenEffectFence(ctx, owner, verifiers); gate != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("opened with a deferrable permit constraint: %v", err)
	}
}

func TestDatabaseOrderEffectFencePostgres(t *testing.T) {
	ctx := t.Context()
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	order := acceptEffectOrder(t, owner, scope, "primary", 1)
	check := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
	}
	if candidate, err := OpenEffectFence(ctx, peer, verifiers); candidate != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ordinary registry credentials opened the effect fence: %v", err)
	}
	gate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	permit := effectPermit(order, CreateCluster, 11)
	request := effectTestRequest(permit)
	consume := func(p EffectPermit, r EffectRequest) (EffectDispatch, error) {
		return gate.Consume(ctx, p, r, fixtureProof("permit", p))
	}
	_, err = consume(permit, request)
	check(err, ErrNotFound)
	check(gate.ConfirmPermitRequest(ctx, request), ErrNotFound)
	if frozen, err := gate.FreezePlan(ctx, order); err != nil || frozen.Digest != permit.Intent.ProviderPlanDigest || frozen.FrozenAt.IsZero() {
		t.Fatalf("cannot bootstrap the installed plan: %+v (%v)", frozen, err)
	}
	_, err = consume(permit, request)
	check(err, ErrDenied)
	check(gate.ConfirmPermitRequest(ctx, request), ErrDenied)
	reserveCNPGTest(t, gate, permit)
	check(gate.ConfirmPermitRequest(ctx, request), nil)
	rotatedAttempt := request
	rotatedAttempt.CNPGAttemptID = effectTestUID(15)
	check(gate.ConfirmPermitRequest(ctx, rotatedAttempt), ErrDenied)
	for _, change := range []func(*EffectRequest){
		func(r *EffectRequest) { r.RequestID = effectTestUID(15) },
		func(r *EffectRequest) { r.CNPGAttemptID = effectTestUID(16) },
		func(r *EffectRequest) {
			r.Intent.Order.Key.Scope.Address.EnvironmentID = peer.config.Scope.Address.EnvironmentID
		},
		func(r *EffectRequest) { r.Intent.Order.AttemptID = effectTestUID(13) },
		func(r *EffectRequest) { r.Intent.Order.DecisionID = effectTestUID(14) },
		func(r *EffectRequest) { r.Intent.Operation = CreateBinding },
		func(r *EffectRequest) { r.Intent.TargetDigest = digest([]byte("another destination")) },
		func(r *EffectRequest) { r.Intent.PlanDigest = digest([]byte("another plan")) },
		func(r *EffectRequest) { r.Intent.Principal = "system:serviceaccount:foreign:writer" },
		func(r *EffectRequest) { r.Intent.PrincipalUID = effectTestUID(17) },
	} {
		wrong := request
		change(&wrong)
		_, err := consume(permit, wrong)
		check(err, ErrDenied)
	}
	_, err = gate.Consume(ctx, permit, request, []byte("caller asserts permission"))
	check(err, ErrDenied)
	expired := permit
	expired.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
	_, err = consume(expired, request)
	check(err, ErrDenied)
	long := permit
	long.ExpiresAt = long.ExpiresAt.Add(5 * time.Minute)
	_, err = consume(long, request)
	check(err, ErrDenied)
	_, err = gate.Find(ctx, order, CreateCluster)
	check(err, ErrNotFound)

	type effectResult struct {
		dispatch EffectDispatch
		err      error
	}
	start := make(chan struct{})
	results := make(chan effectResult, 2)
	for range 2 {
		go func() {
			<-start
			result, err := consume(permit, request)
			results <- effectResult{result, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) || winner.dispatch.Permit != permit || winner.dispatch.ConsumedAt.IsZero() {
		t.Fatalf("expected one admission and one conflict: winner error %v, loser error %v", winner.err, loser.err)
	}
	foreign := order
	foreign.Key.Scope = peer.config.Scope
	_, err = gate.Find(ctx, foreign, CreateCluster)
	check(err, ErrDenied)
	_, err = peer.pool.Exec(ctx, `SELECT * FROM iori_db_order.effect_dispatches`)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("ordinary registry role accessed physical dispatch history: %v", err)
	}
	_, err = owner.pool.Exec(ctx, `INSERT INTO iori_db_order.effect_closures (`+scopeColumns+`, attempt_id, proof_digest)
		VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7)`, append(scopeArgs(foreign.Key.Scope), order.AttemptID, digest([]byte("forged close")))...)
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("effect role crossed its SQL scope: %v", err)
	}
	_, err = consume(permit, request)
	check(err, ErrConflict)
	check(gate.ConfirmPermitRequest(ctx, request), ErrConflict)
	closure, err := gate.Close(ctx, order, fixtureProof("close", order))
	if err != nil || closure.Drained() || len(closure.Unresolved) != 1 || closure.Unresolved[0] != winner.dispatch {
		t.Fatalf("closure lost an unresolved dispatch: %+v (%v)", closure, err)
	}
	check(gate.ConfirmPermitRequest(ctx, request), ErrDenied)
	blocked := effectPermit(order, CreateBinding, 18)
	_, err = consume(blocked, EffectRequest{Intent: blocked.Intent, RequestID: effectTestUID(19)})
	check(err, ErrDenied)
	outcome := EffectOutcome{Intent: permit.Intent, PermitID: permit.ID, RequestID: winner.dispatch.RequestID,
		Disposition: EffectApplied, NativeDigest: digest([]byte("native CREATE UID and request audit"))}
	_, err = gate.Resolve(ctx, outcome, []byte("timeout; assume none"))
	check(err, ErrDenied)
	wrong := outcome
	wrong.RequestID = effectTestUID(17)
	_, err = gate.Resolve(ctx, wrong, fixtureProof("outcome", wrong))
	check(err, ErrDenied)
	resolved, err := gate.Resolve(ctx, outcome, fixtureProof("outcome", outcome))
	if err != nil || resolved.Outcome != outcome || resolved.ResolvedAt.IsZero() {
		t.Fatalf("resolution failed: %+v (%v)", resolved, err)
	}
	replay, err := gate.Resolve(ctx, outcome, fixtureProof("outcome", outcome))
	if err != nil || replay != resolved {
		t.Fatalf("resolution replay changed history: %+v (%v)", replay, err)
	}
	wrong = outcome
	wrong.Disposition = EffectRejected
	_, err = gate.Resolve(ctx, wrong, fixtureProof("outcome", wrong))
	check(err, ErrConflict)
	drained, err := gate.Drain(ctx, order)
	if err != nil || !drained.Drained() || drained.ClosedAt != closure.ClosedAt {
		t.Fatalf("observed close did not drain: %+v (%v)", drained, err)
	}

	other := acceptEffectOrder(t, owner, scope, "reporting", 30)
	if _, err := gate.FreezePlan(ctx, other); err != nil {
		t.Fatal(err)
	}
	ambiguous := effectPermit(other, CreateDatabase, 32)
	reserveCNPGTest(t, gate, ambiguous)
	native := effectTestRequest(ambiguous)
	wal.unavailable.Store(true)
	result, err := consume(ambiguous, native)
	if result != (EffectDispatch{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown WAL reply authorized a dispatch: %+v (%v)", result, err)
	}
	wal.unavailable.Store(false)
	recovered, err := gate.Find(ctx, other, CreateDatabase)
	if err != nil || recovered.Dispatch.ConsumedAt.IsZero() || recovered.Dispatch.RequestID != native.RequestID || recovered.Resolution != nil {
		t.Fatalf("missing uncertain native dispatch: %+v (%v)", recovered, err)
	}
	_, err = consume(ambiguous, native)
	check(err, ErrConflict)
	otherClose, err := gate.Close(ctx, other, fixtureProof("close", other))
	if err != nil || otherClose.Drained() || len(otherClose.Unresolved) != 1 || otherClose.Unresolved[0] != recovered.Dispatch {
		t.Fatalf("ambiguous admission vanished on close: %+v (%v)", otherClose, err)
	}

	race := acceptEffectOrder(t, owner, scope, "race", 40)
	if _, err := gate.FreezePlan(ctx, race); err != nil {
		t.Fatal(err)
	}
	racePermit := effectPermit(race, CreateDatabase, 42)
	reserveCNPGTest(t, gate, racePermit)
	raceRequest := effectTestRequest(racePermit)
	sent := make(chan effectResult, 1)
	closed := make(chan EffectDrain, 1)
	closeError := make(chan error, 1)
	start = make(chan struct{})
	go func() {
		<-start
		result, err := consume(racePermit, raceRequest)
		sent <- effectResult{result, err}
	}()
	go func() {
		<-start
		result, err := gate.Close(ctx, race, fixtureProof("close", race))
		closed <- result
		closeError <- err
	}()
	close(start)
	admission, drain, err := <-sent, <-closed, <-closeError
	if err != nil {
		t.Fatal(err)
	}
	if admission.err == nil {
		if drain.Drained() || len(drain.Unresolved) != 1 || drain.Unresolved[0] != admission.dispatch {
			t.Fatalf("a concurrent close claimed all work drained: %+v", drain)
		}
	} else if !errors.Is(admission.err, ErrDenied) || !drain.Drained() {
		t.Fatalf("expected a closed fence to deny any later admission: %+v (%v)", drain, admission.err)
	}
}

func TestCanonicalDatabaseEffectPlan(t *testing.T) {
	order := EffectOrder{Key: Key{Scope: Scope{InstallationID: "installation", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}, RequestID: "primary"}, AttemptID: effectTestUID(1), DecisionID: effectTestUID(2)}
	plan := effectTestPlan(order)
	want, err := CanonicalEffectPlanDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(plan.Operations)
	if got, err := CanonicalEffectPlanDigest(plan); err != nil || got != want {
		t.Fatalf("ordering changed the plan digest: %q (%v)", got, err)
	}
	plan.Order.DecisionID = effectTestUID(3)
	if got, err := CanonicalEffectPlanDigest(plan); err != nil || got == want {
		t.Fatalf("the admitted decision was absent from the plan digest: %q (%v)", got, err)
	}
	plan.Operations[1] = plan.Operations[0]
	if _, err := CanonicalEffectPlanDigest(plan); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate descriptor accepted: %v", err)
	}
}

func TestFrozenDatabaseEffectPlanPostgres(t *testing.T) {
	ctx := t.Context()
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	var configState atomic.Int32
	rotated := func(order EffectOrder) EffectPlan {
		plan := effectTestPlan(order)
		for i := range plan.Operations {
			if plan.Operations[i].Operation == CreateDatabase {
				plan.Operations[i].TargetDigest = digest([]byte("same name, replacement namespace UID"))
				plan.Operations[i].PrincipalUID = effectTestUID(95)
			}
		}
		return plan
	}
	verifiers.CurrentPlan = func(_ context.Context, order EffectOrder) (EffectPlan, error) {
		switch configState.Load() {
		case 1:
			return EffectPlan{}, ErrNotFound
		case 2:
			return rotated(order), nil
		default:
			return effectTestPlan(order), nil
		}
	}
	gate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	check := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
	}
	consume := func(permit EffectPermit, uid int) (EffectDispatch, error) {
		request := effectTestRequest(permit)
		request.RequestID = effectTestUID(uid)
		return gate.Consume(ctx, permit, request, fixtureProof("permit", permit))
	}
	order := acceptEffectOrder(t, owner, scope, "primary", 50)
	_, err = gate.FindFrozenPlan(ctx, order)
	check(err, ErrNotFound)
	foreign := order
	foreign.Key.Scope = peer.config.Scope
	_, err = gate.FindFrozenPlan(ctx, foreign)
	check(err, ErrDenied)
	cluster := effectPermit(order, CreateCluster, 52)
	configState.Store(1)
	_, err = gate.FreezePlan(ctx, order)
	check(err, ErrUnavailable)
	_, err = consume(cluster, 53)
	check(err, ErrUnavailable)
	configState.Store(0)
	first, err := gate.FreezePlan(ctx, order)
	if err != nil || first.Digest != cluster.Intent.ProviderPlanDigest || first.FrozenAt.IsZero() {
		t.Fatalf("expected exact immutable plan: %+v (%v)", first, err)
	}
	wal.unavailable.Store(true)
	unconfirmed, err := gate.FindFrozenPlan(ctx, order)
	wal.unavailable.Store(false)
	check(err, ErrUnavailable)
	if unconfirmed.Digest != "" || !unconfirmed.FrozenAt.IsZero() || unconfirmed.Plan.Operations != nil {
		t.Fatal("unconfirmed snapshot disclosed the frozen plan")
	}
	replay, err := gate.FreezePlan(ctx, order)
	if err != nil || replay.Digest != first.Digest || replay.FrozenAt != first.FrozenAt || !slices.Equal(replay.Plan.Operations, first.Plan.Operations) {
		t.Fatalf("freeze replay changed immutable plan: %+v (%v)", replay, err)
	}
	_, err = consume(cluster, 54)
	check(err, ErrDenied)
	reserveCNPGTest(t, gate, cluster)
	write, err := consume(cluster, 53)
	if err != nil || write.Permit != cluster {
		t.Fatalf("exact frozen Cluster descriptor denied: %+v (%v)", write, err)
	}
	split := effectPermit(order, CreateDatabase, 55)
	split.Intent.TargetDigest = cluster.Intent.TargetDigest
	split.Intent.PrincipalUID = effectTestUID(95)
	_, err = consume(split, 56)
	check(err, ErrDenied)

	configState.Store(2)
	_, err = gate.FreezePlan(ctx, order)
	check(err, ErrConflict)
	_, err = consume(effectPermit(order, CreateMigrationRole, 57), 58)
	check(err, ErrDenied) // This descriptor is unchanged but the installed whole plan differs.
	_, err = consume(effectPermitForPlan(rotated(order), CreateDatabase, 59), 60)
	check(err, ErrDenied) // A newly signed current plan cannot move a remaining effect.
	_, err = gate.Find(ctx, order, CreateDatabase)
	check(err, ErrNotFound)
	old, err := gate.Find(ctx, order, CreateCluster)
	if err != nil || old.Dispatch != write {
		t.Fatalf("rotated configuration hid the unresolved original effect: %+v (%v)", old, err)
	}

	drain, err := gate.Close(ctx, order, fixtureProof("close", order))
	if err != nil || drain.ClosedAt.IsZero() || len(drain.Unresolved) != 1 {
		t.Fatalf("could not close the order with its unresolved dispatch: %+v (%v)", drain, err)
	}
	configState.Store(1)
	historical, err := gate.FindFrozenPlan(ctx, order)
	if err != nil || historical.Plan.Order != order || historical.Digest != first.Digest ||
		historical.FrozenAt != first.FrozenAt || !slices.Equal(historical.Plan.Operations, first.Plan.Operations) {
		t.Fatalf("closed order lost its original provider evidence: %+v (%v)", historical, err)
	}

	configState.Store(2)
	untouched := acceptEffectOrder(t, owner, scope, "untouched", 61)
	closed, err := gate.Close(ctx, untouched, fixtureProof("close", untouched))
	if err != nil || !closed.Drained() {
		t.Fatalf("a zero-effect admitted order cannot close: %+v (%v)", closed, err)
	}
	_, err = gate.FreezePlan(ctx, untouched)
	check(err, ErrDenied)
	_, err = consume(effectPermitForPlan(rotated(untouched), CreateCluster, 63), 64)
	check(err, ErrDenied)
	_, err = gate.FindFrozenPlan(ctx, untouched)
	check(err, ErrNotFound)

	configState.Store(0)
	during := acceptEffectOrder(t, owner, scope, "during-wal", 65)
	if _, err := gate.FreezePlan(ctx, during); err != nil {
		t.Fatal(err)
	}
	verifiers.VerifyPermit = func(_ context.Context, value EffectPermit, proof []byte) (bool, error) {
		configState.Store(2)
		return bytes.Equal(proof, fixtureProof("permit", value)), nil
	}
	rotatingGate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	candidate := effectPermit(during, CreateCluster, 67)
	reserveCNPGTest(t, gate, candidate)
	result, err := rotatingGate.Consume(ctx, candidate, effectTestRequest(candidate), fixtureProof("permit", candidate))
	if result != (EffectDispatch{}) || !errors.Is(err, ErrDenied) {
		t.Fatalf("a rotated plan returned a physical grant: %+v (%v)", result, err)
	}
	unknown, err := rotatingGate.Find(ctx, during, CreateCluster)
	if err != nil || unknown.Dispatch.Permit != candidate || unknown.Resolution != nil {
		t.Fatalf("an uncertain dispatch was lost on provider rotation: %+v (%v)", unknown, err)
	}
}

func effectTestUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func effectPermit(order EffectOrder, operation EffectOperation, id int) EffectPermit {
	return effectPermitForPlan(effectTestPlan(order), operation, id)
}

func effectTestPlan(order EffectOrder) EffectPlan {
	plan := EffectPlan{Order: order}
	for _, operation := range effectOperations {
		descriptor := EffectDescriptor{Operation: operation, TargetDigest: digest([]byte("native target " + operation)),
			PlanDigest: digest([]byte("exact request " + operation)), Principal: "system:serviceaccount:database-infra:writer",
			PrincipalUID: effectTestUID(90)}
		if operation == CreateBinding {
			// Exercise the SQL constraint at the maximum supported name length.
			descriptor.Principal, descriptor.PrincipalUID = strings.Repeat("b", 256), effectTestUID(91)
		}
		plan.Operations = append(plan.Operations, descriptor)
	}
	return plan
}

func effectPermitForPlan(plan EffectPlan, operation EffectOperation, id int) EffectPermit {
	planDigest, _ := CanonicalEffectPlanDigest(plan)
	index := slices.IndexFunc(plan.Operations, func(row EffectDescriptor) bool { return row.Operation == operation })
	descriptor := plan.Operations[index]
	permit := EffectPermit{ID: effectTestUID(id), RequestID: effectTestUID(id + 1), ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond),
		Intent: EffectIntent{Order: plan.Order, Operation: operation, ProviderPlanDigest: planDigest, TargetDigest: descriptor.TargetDigest,
			PlanDigest: descriptor.PlanDigest, Principal: descriptor.Principal, PrincipalUID: descriptor.PrincipalUID}}
	if operation == CreateBinding {
		permit.Intent.BindingPayloadDigest = digest([]byte("credential-bearing request fixture"))
	} else {
		permit.CNPGAttemptID = effectTestUID(1000 + id)
	}
	return permit
}

func effectTestRequest(permit EffectPermit) EffectRequest {
	return EffectRequest{Intent: permit.Intent, RequestID: permit.RequestID, CNPGAttemptID: permit.CNPGAttemptID}
}

func reserveCNPGTest(t *testing.T, gate *EffectFence, permit EffectPermit) {
	t.Helper()
	if err := gate.ReserveCNPGCreate(t.Context(), permit.Intent, permit.CNPGAttemptID); err != nil {
		t.Fatalf("reserve exact CNPG attempt: %v", err)
	}
}

func acceptEffectOrder(t *testing.T, registry *Store, scope Scope, request string, id int) EffectOrder {
	t.Helper()
	order := EffectOrder{Key: Key{scope, request}, AttemptID: effectTestUID(id), DecisionID: effectTestUID(id + 1)}
	admission := Admission{Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID, Class: spec.DatabaseClassPostgresSmall,
		ControllerSubjectID: "service_account:controller", AssignmentGeneration: 1, SpecRevision: 2,
		SpecDigest: digest([]byte("spec")), ProtectedTargetsDigest: digest([]byte("targets"))}
	if _, err := registry.Accept(t.Context(), admission, fixtureProof("order", admission)); err != nil {
		t.Fatal(err)
	}
	return order
}

func effectFenceFixture(t *testing.T) (owner, peer *Store, verifiers EffectVerifiers, wal *fixtureWAL, scope Scope) {
	t.Helper()
	scope = Scope{InstallationID: "installation", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	foreign := scope
	foreign.Address.EnvironmentID = "ien-00000000000000002"
	ownerConfig, peerConfig, _ := ownerFixture(t, scope, foreign)
	ctx := t.Context()
	operatorConfig := ownerConfig.Copy()
	operatorConfig.ConnConfig.User = "iori_dl01_admin"
	operator, err := pgxpool.NewWithConfig(ctx, operatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(operator.Close)
	for _, statement := range []string{
		`DO $$ BEGIN
			PERFORM pg_advisory_xact_lock(20261211030000);
			IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_db_order_effect_runtime') THEN
				CREATE ROLE iori_db_order_effect_runtime NOLOGIN NOINHERIT;
			END IF;
		END $$`,
		effectsSQL,
		`GRANT iori_db_order_effect_runtime TO iori_database_order_fixture_login`,
	} {
		if _, err := operator.Exec(ctx, statement, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	config := Config{Scope: scope, ClusterID: "cnpg", NamespaceUID: effectTestUID(99),
		Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "database/data/account/staging",
		VerifyAdmission: func(_ context.Context, value Admission, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("order", value)))
		},
		VerifyResources: func(context.Context, ResourceAttestation, []byte) (ProofVerification, error) {
			return ProofVerification{}, ErrUnavailable
		},
		VerifyPublication: func(context.Context, PublicationAttestation, []byte) (ProofVerification, error) {
			return ProofVerification{}, ErrUnavailable
		},
	}
	wal = new(fixtureWAL)
	owner, err = Open(ctx, ownerConfig, config, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	config.Scope = foreign
	peer, err = Open(ctx, peerConfig, config, new(fixtureWAL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	verifiers = EffectVerifiers{
		MaxPermitLifetime: 2 * time.Minute,
		CurrentPlan:       func(_ context.Context, order EffectOrder) (EffectPlan, error) { return effectTestPlan(order), nil },
		VerifyPermit: func(_ context.Context, value EffectPermit, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("permit", value)), nil
		},
		VerifyBindingIssuance: func(_ context.Context, value BindingIssuance, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("issuance", value)), nil
		},
		VerifyOutcome: func(_ context.Context, value EffectOutcome, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("outcome", value)))
		},
		VerifyClose: func(_ context.Context, value EffectOrder, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(bytes.Equal(proof, fixtureProof("close", value)))
		},
	}
	return owner, peer, verifiers, wal, scope
}

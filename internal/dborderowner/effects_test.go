// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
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
	request := EffectRequest{Intent: permit.Intent, RequestID: effectTestUID(12)}
	consume := func(p EffectPermit, r EffectRequest) (EffectDispatch, error) {
		return gate.Consume(ctx, p, r, fixtureProof("permit", p))
	}
	for _, change := range []func(*EffectRequest){
		func(r *EffectRequest) {
			r.Intent.Order.Key.Scope.Address.EnvironmentID = peer.config.Scope.Address.EnvironmentID
		},
		func(r *EffectRequest) { r.Intent.Order.AttemptID = effectTestUID(13) },
		func(r *EffectRequest) { r.Intent.Order.DecisionID = effectTestUID(14) },
		func(r *EffectRequest) { r.Intent.Operation = CreateBinding },
		func(r *EffectRequest) { r.Intent.TargetDigest = digest([]byte("another destination")) },
		func(r *EffectRequest) { r.Intent.PlanDigest = digest([]byte("another plan")) },
		func(r *EffectRequest) { r.Intent.Principal = "system:serviceaccount:foreign:writer" },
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
	for _, uid := range []string{effectTestUID(15), effectTestUID(16)} {
		go func() {
			<-start
			result, err := consume(permit, EffectRequest{Intent: permit.Intent, RequestID: uid})
			results <- effectResult{result, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) || winner.dispatch.Permit != permit || winner.dispatch.ConsumedAt.IsZero() {
		t.Fatalf("expected one admission and one conflict: %+v / %+v", winner, loser)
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
	_, err = consume(permit, EffectRequest{Intent: permit.Intent, RequestID: winner.dispatch.RequestID})
	check(err, ErrConflict)
	closure, err := gate.Close(ctx, order, fixtureProof("close", order))
	if err != nil || closure.Drained() || len(closure.Unresolved) != 1 || closure.Unresolved[0] != winner.dispatch {
		t.Fatalf("closure lost an unresolved dispatch: %+v (%v)", closure, err)
	}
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
	ambiguous := effectPermit(other, CreateDatabase, 32)
	native := EffectRequest{Intent: ambiguous.Intent, RequestID: effectTestUID(33)}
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
	racePermit := effectPermit(race, CreateDatabase, 42)
	raceRequest := EffectRequest{Intent: racePermit.Intent, RequestID: effectTestUID(43)}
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

func effectTestUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func effectPermit(order EffectOrder, operation EffectOperation, id int) EffectPermit {
	return EffectPermit{ID: effectTestUID(id), ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond),
		Intent: EffectIntent{Order: order, Operation: operation, TargetDigest: digest([]byte("native target")),
			PlanDigest: digest([]byte("exact native plan")), Principal: "system:serviceaccount:database-infra:writer"}}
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
	ownerConfig, peerConfig := ownerFixture(t, scope, foreign)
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
				CREATE ROLE iori_db_order_effect_runtime NOLOGIN;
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
		VerifyAdmission: func(_ context.Context, value Admission, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("order", value)), nil
		},
		VerifyResources:   func(context.Context, ResourceAttestation, []byte) (bool, error) { return false, ErrUnavailable },
		VerifyPublication: func(context.Context, PublicationAttestation, []byte) (bool, error) { return false, ErrUnavailable },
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
		VerifyPermit: func(_ context.Context, value EffectPermit, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("permit", value)), nil
		},
		VerifyOutcome: func(_ context.Context, value EffectOutcome, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("outcome", value)), nil
		},
		VerifyClose: func(_ context.Context, value EffectOrder, proof []byte) (bool, error) {
			return bytes.Equal(proof, fixtureProof("close", value)), nil
		},
	}
	return owner, peer, verifiers, wal, scope
}

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"errors"
	"testing"
)

func TestDatabaseOrderCNPGCreateAttemptPostgres(t *testing.T) {
	ctx := t.Context()
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	order := acceptEffectOrder(t, owner, scope, "cnpg-attempt", 150)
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
	consume := func(permit EffectPermit) (EffectDispatch, error) {
		return gate.Consume(ctx, permit, effectTestRequest(permit), fixtureProof("permit", permit))
	}
	first := effectPermit(order, CreateCluster, 152)
	successor := effectPermit(order, CreateCluster, 154)
	check(gate.ReserveCNPGCreate(ctx, first.Intent, first.CNPGAttemptID), ErrNotFound)
	if _, err := gate.FreezePlan(ctx, order); err != nil {
		t.Fatal(err)
	}
	check(gate.ReserveCNPGCreate(ctx, first.Intent, ""), ErrInvalid)
	binding := effectPermit(order, CreateBinding, 156)
	check(gate.ReserveCNPGCreate(ctx, binding.Intent, first.CNPGAttemptID), ErrInvalid)
	binding.CNPGAttemptID = first.CNPGAttemptID
	_, err = consume(binding)
	check(err, ErrInvalid)
	_, err = consume(first)
	check(err, ErrDenied)
	wrongIntent := first.Intent
	wrongIntent.TargetDigest = digest([]byte("foreign region endpoint"))
	check(gate.ReserveCNPGCreate(ctx, wrongIntent, first.CNPGAttemptID), ErrDenied)

	wal.unavailable.Store(true)
	reserveErr := gate.ReserveCNPGCreate(ctx, first.Intent, first.CNPGAttemptID)
	unconfirmed, readErr := gate.FindCNPGCreateAttempt(ctx, order, CreateCluster)
	wal.unavailable.Store(false)
	check(reserveErr, ErrUnavailable)
	check(readErr, ErrUnavailable)
	if unconfirmed != (CNPGCreateAttempt{}) {
		t.Fatal("unconfirmed WAL exposed an attempt")
	}
	recovering, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := recovering.FindCNPGCreateAttempt(ctx, order, CreateCluster)
	check(err, nil)
	if attempt.Intent != first.Intent || attempt.CNPGAttemptID != first.CNPGAttemptID || attempt.ReservedAt.IsZero() || !attempt.RetiredAt.IsZero() {
		t.Fatal("lost confirmation did not recover the exact original reservation")
	}
	check(recovering.ReserveCNPGCreate(ctx, first.Intent, first.CNPGAttemptID), ErrConflict)
	check(recovering.ReserveCNPGCreate(ctx, successor.Intent, successor.CNPGAttemptID), ErrConflict)
	check(recovering.RetireCNPGCreate(ctx, wrongIntent, first.CNPGAttemptID), ErrConflict)
	check(recovering.RetireCNPGCreate(ctx, first.Intent, successor.CNPGAttemptID), ErrConflict)
	foreign := first.Intent
	foreign.Order.Key.Scope = peer.config.Scope
	check(recovering.RetireCNPGCreate(ctx, foreign, first.CNPGAttemptID), ErrDenied)

	wal.unavailable.Store(true)
	retireErr := recovering.RetireCNPGCreate(ctx, first.Intent, first.CNPGAttemptID)
	wal.unavailable.Store(false)
	check(retireErr, ErrUnavailable)
	check(recovering.RetireCNPGCreate(ctx, first.Intent, first.CNPGAttemptID), nil)
	retired, err := recovering.FindCNPGCreateAttempt(ctx, order, CreateCluster)
	check(err, nil)
	if retired.CNPGAttemptID != attempt.CNPGAttemptID || !retired.ReservedAt.Equal(attempt.ReservedAt) || retired.RetiredAt.Before(retired.ReservedAt) {
		t.Fatal("recovery changed reservation identity or lost its retirement")
	}
	check(recovering.ReserveCNPGCreate(ctx, first.Intent, first.CNPGAttemptID), ErrConflict)
	otherOperation := effectPermit(order, CreateRuntimeRole, 158)
	check(recovering.ReserveCNPGCreate(ctx, otherOperation.Intent, first.CNPGAttemptID), ErrConflict)
	check(recovering.ReserveCNPGCreate(ctx, successor.Intent, successor.CNPGAttemptID), nil)
	_, err = consume(first)
	check(err, ErrDenied)
	winner, err := consume(successor)
	check(err, nil)
	record, err := recovering.Find(ctx, order, CreateCluster)
	check(err, nil)
	if record.Dispatch != winner || record.Dispatch.Permit.CNPGAttemptID != successor.CNPGAttemptID {
		t.Fatal("dispatch did not retain its reservation identity")
	}
	check(recovering.RetireCNPGCreate(ctx, successor.Intent, successor.CNPGAttemptID), ErrConflict)
	check(recovering.ReserveCNPGCreate(ctx, successor.Intent, first.CNPGAttemptID), ErrConflict)
	reserveCNPGTest(t, recovering, otherOperation)
	_, err = recovering.Close(ctx, order, fixtureProof("close", order))
	check(err, nil)
	check(recovering.RetireCNPGCreate(ctx, otherOperation.Intent, otherOperation.CNPGAttemptID), nil)
	check(recovering.ReserveCNPGCreate(ctx, otherOperation.Intent, effectTestUID(1170)), ErrDenied)
}

func TestDatabaseOrderCNPGCreateAttemptRacesPostgres(t *testing.T) {
	ctx := t.Context()
	owner, _, verifiers, _, scope := effectFenceFixture(t)
	order := acceptEffectOrder(t, owner, scope, "cnpg-races", 160)
	gate, err := OpenEffectFence(ctx, owner, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.FreezePlan(ctx, order); err != nil {
		t.Fatal(err)
	}
	first, second := effectPermit(order, CreateDatabase, 162), effectPermit(order, CreateDatabase, 164)
	type reservation struct {
		permit EffectPermit
		err    error
	}
	start, results := make(chan struct{}), make(chan reservation, 2)
	for _, permit := range []EffectPermit{first, second} {
		go func() {
			<-start
			results <- reservation{permit, gate.ReserveCNPGCreate(ctx, permit.Intent, permit.CNPGAttemptID)}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || !errors.Is(loser.err, ErrConflict) {
		t.Fatalf("reserve race returned %v and %v", winner.err, loser.err)
	}
	permit := winner.permit
	start, spendResult, retireResult := make(chan struct{}), make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		_, err := gate.Consume(ctx, permit, effectTestRequest(permit), fixtureProof("permit", permit))
		spendResult <- err
	}()
	go func() {
		<-start
		retireResult <- gate.RetireCNPGCreate(ctx, permit.Intent, permit.CNPGAttemptID)
	}()
	close(start)
	spend, retire := <-spendResult, <-retireResult
	switch {
	case spend == nil && errors.Is(retire, ErrConflict):
		if err := gate.ReserveCNPGCreate(ctx, loser.permit.Intent, loser.permit.CNPGAttemptID); !errors.Is(err, ErrConflict) {
			t.Fatalf("spent operation allowed another reservation: %v", err)
		}
	case retire == nil && errors.Is(spend, ErrDenied):
		reserveCNPGTest(t, gate, effectPermit(order, CreateDatabase, 166))
	default:
		t.Fatalf("consume/retire race returned %v and %v", spend, retire)
	}
}

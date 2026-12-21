// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	_ "embed"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed qualification.sql
var qualificationSQL string

func TestDatabaseOrderQualificationPostgres(t *testing.T) {
	ctx := t.Context()
	owner, peer, verifiers, wal, scope := effectFenceFixture(t)
	operatorConfig := owner.pool.Config()
	operatorConfig.ConnConfig.User = "iori_dl01_admin"
	operatorConfig.AfterConnect = nil
	operator, err := pgxpool.NewWithConfig(ctx, operatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(operator.Close)
	execute := func(sql string, args ...any) {
		t.Helper()
		if _, err := operator.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const login = "iori_database_order_qualification_test_login"
	execute(`CREATE ROLE iori_db_order_qualification NOLOGIN`)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := operator.Exec(ctx, `DROP POLICY IF EXISTS scoped_qualification ON iori_db_order.orders;
			DROP POLICY IF EXISTS scoped_qualification ON iori_db_order.effect_plans;
			DROP POLICY IF EXISTS scoped_qualification ON iori_db_order.effect_closures;
			DROP FUNCTION IF EXISTS iori_db_order.qualification_frozen_plan(text,text,text,text,text,uuid,uuid,text);
			DROP OWNED BY iori_db_order_qualification;
			DROP ROLE IF EXISTS `+login+`; DROP ROLE iori_db_order_qualification`, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Error(err)
		}
	})
	execute(qualificationSQL, pgx.QueryExecModeSimpleProtocol)
	execute(`CREATE ROLE ` + login + ` LOGIN IN ROLE iori_db_order_qualification`)
	execute(`INSERT INTO iori_db_order.runtime_scopes (login_oid, login_name, `+scopeColumns+`)
		SELECT oid, rolname, $1, $2, $3, $4, $5 FROM pg_catalog.pg_roles WHERE rolname = $6`,
		append(scopeArgs(scope), login)...)

	writer, err := Open(ctx, owner.pool.Config(), owner.config, wal)
	if err != nil {
		t.Fatalf("existing writer rejected after enrollment: %v", err)
	}
	t.Cleanup(writer.Close)
	gate, err := OpenEffectFence(ctx, writer, verifiers)
	if err != nil {
		t.Fatalf("existing fence rejected after enrollment: %v", err)
	}
	metadataConfig := operatorConfig.Copy()
	metadataConfig.ConnConfig.User = "iori_database_order_fixture_metadata_login"
	metadata, err := OpenMetadataReader(ctx, metadataConfig, owner.config, wal)
	if err != nil {
		t.Fatalf("existing metadata reader rejected after enrollment: %v", err)
	}
	t.Cleanup(metadata.Close)
	for _, wrong := range []*pgxpool.Config{writer.pool.Config(), metadataConfig} {
		if r, err := OpenQualificationReader(ctx, wrong, scope, wal); r != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("qualification opened with another role: %v", err)
		}
	}
	readerConfig := operatorConfig.Copy()
	readerConfig.ConnConfig.User = login
	if r, err := OpenQualificationReader(ctx, readerConfig, peer.config.Scope, wal); r != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("qualification opened outside enrolled scope: %v", err)
	}
	reader, err := OpenQualificationReader(ctx, readerConfig, scope, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)

	order := acceptEffectOrder(t, writer, scope, "primary", 1)
	accepted, err := writer.Find(ctx, order.Key)
	if err != nil {
		t.Fatal(err)
	}
	assertState := func(frozen, closed bool) {
		t.Helper()
		state, err := reader.Read(ctx, order)
		want := QualificationOrder{Accepted: accepted.Accepted, Frozen: frozen, Closed: closed}
		if state != want || err != nil {
			t.Fatalf("want %+v, got %+v (%v)", want, state, err)
		}
	}
	assertState(false, false)
	published, err := OpenPublishedQualificationReader(ctx, readerConfig, scope, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(published.Close)
	if published.registry.pool.Stat().TotalConns() != 0 {
		t.Fatal("issuer read PostgreSQL before a request")
	}
	confirm := func(request EffectOrder) func(context.Context, QualificationOrder) error {
		return func(ctx context.Context, candidate QualificationOrder) error {
			confirmed, err := reader.Read(ctx, request)
			if err != nil || candidate != confirmed || confirmed.Frozen || confirmed.Closed {
				return ErrUnavailable
			}
			return nil
		}
	}
	if got, err := published.ReadOpen(ctx, order, confirm(order)); err != nil || got != (QualificationOrder{Accepted: accepted.Accepted}) {
		t.Fatalf("issuer could not use the controller observation: %+v %v", got, err)
	}
	if got, err := published.ReadOpen(ctx, order, nil); !errors.Is(err, ErrInvalid) || got != (QualificationOrder{}) {
		t.Fatal("issued a result without a controller")
	}
	wal.unavailable.Store(true)
	if state, err := published.ReadOpen(ctx, order, func(context.Context, QualificationOrder) error {
		t.Fatal("released unconfirmed WAL to the observation callback")
		return nil
	}); state != (QualificationOrder{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("issuer released an unconfirmed order: %+v %v", state, err)
	}
	wal.unavailable.Store(false)
	if _, err := reader.ReadFrozenPlan(ctx, order); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unfrozen order: %v", err)
	}
	frozen, err := gate.FreezePlan(ctx, order)
	if err != nil {
		t.Fatal(err)
	}
	assertState(true, false)
	if got, err := published.ReadOpen(ctx, order, confirm(order)); !errors.Is(err, ErrDenied) || got != (QualificationOrder{}) {
		t.Fatal("issuer treated a frozen order as open")
	}
	if _, err := gate.Close(ctx, order, fixtureProof("close", order)); err != nil {
		t.Fatal(err)
	}
	assertState(true, true)
	plan, err := reader.ReadFrozenPlan(ctx, order)
	if err != nil || plan.Digest != frozen.Digest || plan.Plan.Order != order || !plan.FrozenAt.Equal(frozen.FrozenAt) {
		t.Fatalf("qualification lost the exact frozen plan: %v", err)
	}

	closedBeforeFreeze := acceptEffectOrder(t, writer, scope, "closed-before-freeze", 10)
	if _, err := gate.Close(ctx, closedBeforeFreeze, fixtureProof("close", closedBeforeFreeze)); err != nil {
		t.Fatal(err)
	}
	if state, err := reader.Read(ctx, closedBeforeFreeze); err != nil || !state.Closed || state.Frozen {
		t.Fatalf("closure without plan lost: %+v (%v)", state, err)
	}

	for _, change := range []func(*EffectOrder){
		func(order *EffectOrder) { order.AttemptID = effectTestUID(80) },
		func(order *EffectOrder) { order.DecisionID = effectTestUID(81) },
		func(order *EffectOrder) { order.Key.Scope = peer.config.Scope },
	} {
		wrong := order
		change(&wrong)
		if state, err := reader.Read(ctx, wrong); state != (QualificationOrder{}) || !errors.Is(err, ErrDenied) {
			t.Fatalf("wrong order released state: %+v (%v)", state, err)
		}
		if _, err := reader.ReadFrozenPlan(ctx, wrong); !errors.Is(err, ErrDenied) {
			t.Fatalf("wrong order released the frozen plan: %v", err)
		}
	}
	for _, statement := range []string{
		`SELECT plan FROM iori_db_order.effect_plans`,
		`SELECT proof_digest FROM iori_db_order.effect_closures`,
		`SELECT * FROM iori_db_order.publications`,
		`DELETE FROM iori_db_order.effect_closures`,
	} {
		if _, err := reader.registry.pool.Exec(ctx, statement); err == nil {
			t.Fatalf("reader could execute %s", statement)
		}
	}
	wal.unavailable.Store(true)
	if state, err := reader.Read(ctx, order); state != (QualificationOrder{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed WAL released state: %+v (%v)", state, err)
	}
	if _, err := reader.ReadFrozenPlan(ctx, order); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfirmed WAL released the frozen plan: %v", err)
	}
	wal.unavailable.Store(false)
	if got, err := published.ReadOpen(ctx, closedBeforeFreeze, confirm(closedBeforeFreeze)); !errors.Is(err, ErrDenied) || got != (QualificationOrder{}) {
		t.Fatal("issuer treated an unfrozen but closed order as open")
	}
	execute(`DROP POLICY scoped_qualification ON iori_db_order.effect_closures`)
	// A missing policy now hides the only fence from the issuer's ordinary
	// SELECT. No result may escape without a fresh, independent observation.
	asked := false
	if got, err := published.ReadOpen(ctx, closedBeforeFreeze, func(ctx context.Context, candidate QualificationOrder) error {
		asked = true
		return confirm(closedBeforeFreeze)(ctx, candidate)
	}); !asked || !errors.Is(err, ErrUnavailable) || got != (QualificationOrder{}) {
		t.Fatalf("missing closure policy produced an open order: %+v observed=%v error=%v", got, asked, err)
	}
	if state, err := reader.Read(ctx, order); state != (QualificationOrder{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing RLS could look like an open fence: %+v (%v)", state, err)
	}
}

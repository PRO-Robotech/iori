// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

func checkMigrationBrokerWorkFixture(t *testing.T, admin, observer *pgxpool.Pool, base *pgxpool.Config, wal *migrationFixtureWAL, writer *CNPGMigrationLeasePostgres,
	req CNPGMigrationLeaseRequest,
) {
	t.Helper()
	ctx := t.Context()
	db := &req.Key.Database
	db.Order.Key.Scope.InstallationID, req.Job.InstallationID = "iori-mvp", "iori-mvp"
	db.Namespace.Scope = db.Order.Key.Scope
	a := db.Namespace.Scope.Address
	db.SourceID = databaseidentity.SourceID("iori-mvp", a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, db.Order.Key.RequestID)
	req.Key.Login = cnpgMigrationLogin(req.Job, db.Resources)
	lease, err := writer.Reserve(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	readCfg := base.Copy()
	readCfg.ConnConfig.User = "iori_job_migration_reader"
	stage, err := OpenCNPGMigrationLeaseReaderPostgres(ctx, readCfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stage.Close)
	if err := stage.ConfirmHolderStageSource(ctx); err != nil {
		t.Fatal("installed stage reader failed source confirmation", err)
	}
	cfg := base.Copy()
	cfg.ConnConfig.User = "iori_api"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var denied *pgconn.PgError
	_, err = pool.Exec(ctx, `SELECT * FROM iori_job_migration_holder_stage.pending('00000000-0000-0000-0000-000000000000',1,1)`)
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("API login was able to query the holder stage queue", err)
	}
	journal, err := store.NewMigrationBrokerWorkStore(ctx, pool, wal)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(data any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	recipient := uuid.NewString()
	issue := func(attempt, pod string) json.RawMessage {
		return encode(map[string]any{
			"lease": lease, "operation": "issue", "recipientUid": recipient, "handoff": map[string]any{"Witness": pod, "AttemptID": attempt},
		})
	}
	original := issue(uuid.NewString(), req.Key.PodUID)
	freshAttempt := issue(uuid.NewString(), req.Key.PodUID)
	if _, err := admin.Exec(ctx, "GRANT EXECUTE ON FUNCTION iori_job_migration_broker.submit(jsonb,numeric) TO PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfirmMigrationAPIGrants(ctx, observer); !errors.Is(err, store.ErrWALUnavailable) {
		t.Fatalf("controller accepted an unintended broker grant: %v", err)
	}
	if _, err := store.NewMigrationBrokerWorkStore(ctx, pool, wal); err != nil {
		t.Fatalf("broker constructor audited the installed contract: %v", err)
	}
	if err := journal.Submit(ctx, original); !errors.Is(err, store.ErrWALUnavailable) {
		t.Fatalf("broker submitted work after ACL drift: %v", err)
	}
	if _, err := admin.Exec(ctx, "REVOKE EXECUTE ON FUNCTION iori_job_migration_broker.submit(jsonb,numeric) FROM PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfirmMigrationAPIGrants(ctx, observer); err != nil {
		t.Fatal("controller rejected restored broker grants", err)
	}
	if err := journal.Submit(ctx, original); err != nil {
		t.Fatal("store issue", err)
	}
	if err := journal.Submit(ctx, freshAttempt); err != nil {
		t.Fatal("new Prepare attempt cannot recover the same accepted issue", err)
	}
	if records, err := stage.PendingHolderStages(ctx, "", 8); err != nil || len(records) != 1 || records[0] != (CNPGMigrationPendingHolderStage{
		DecisionID: req.Key.DecisionID, Lease: lease, RecipientUID: recipient,
	}) {
		t.Fatal("enroller could not see the exact reserved holder stage", err)
	}
	if err := journal.Submit(ctx, issue(uuid.NewString(), uuid.NewString())); !errors.Is(err, store.ErrMigrationBrokerWorkConflict) {
		t.Fatal("a different Pod could replace the broker intent", err)
	}
	actor, claim := uuid.NewString(), uuid.NewString()
	work, err := journal.Claim(ctx, actor, claim)
	if err != nil || work == nil || work.Worker != actor || work.Claim != claim {
		t.Fatal("worker lost the claim", err)
	}
	if got, err := journal.ReadClaim(ctx, freshAttempt, actor, claim); err != nil || got != nil {
		t.Fatal("the selected worker could replace its original Prepare locator", err)
	}
	if got, err := journal.ReadClaim(ctx, original, actor, claim); err != nil || got == nil {
		t.Fatal("original worker did not obtain its exact claim", err)
	}
	if got, err := journal.Claim(ctx, uuid.NewString(), uuid.NewString()); err != nil || got != nil {
		t.Fatal("a second actor replaced an unexpired claim", err)
	}
	result := encode(map[string]any{"outcome": "issued", "sql": CNPGMigrationSQLIdentity{LoginOID: 9091, ValidUntil: req.ExpiresAt}})
	wal.reject.Store(true)
	if err := journal.Complete(ctx, original, actor, claim, result); err == nil {
		t.Fatal("an unconfirmed WAL result acknowledged the SQL effect")
	}
	wal.reject.Store(false)
	if err := journal.Complete(ctx, original, actor, claim, result); err != nil {
		t.Fatal("exact result was not recoverable", err)
	}
	if err := journal.Complete(ctx, original, actor, claim, encode(map[string]any{"outcome": "denied"})); !errors.Is(err, store.ErrMigrationBrokerWorkConflict) {
		t.Fatal("completed action accepted a replacement result", err)
	}
	if issued, err := writer.ConfirmIssued(ctx, lease, 9091); err != nil || issued.Phase != CNPGMigrationIssued {
		t.Fatal("issuer could not acknowledge the reserved action", err)
	}
	if got, err := journal.Read(ctx, freshAttempt); err != nil || got == nil || len(got.Result) == 0 {
		t.Fatal("acknowledged Job lost its exact broker result after a new Prepare attempt", err)
	}
	if got, err := journal.ReadClaim(ctx, original, actor, claim); err != nil || got != nil {
		t.Fatal("an acknowledged lease could still dispatch the original effect", err)
	}
	closing, err := writer.BeginRevoke(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := journal.Read(ctx, original); err != nil || got != nil {
		t.Fatal("closing lease exposed its prior issue result", err)
	}
	if records, err := stage.PendingHolderStages(ctx, "", 8); err != nil || len(records) != 0 {
		t.Fatal("closing lease remained eligible for stage enrollment", err)
	}
	drain := encode(map[string]any{"lease": closing, "operation": "drain"})
	if err := journal.Submit(ctx, drain); err != nil {
		t.Fatal("could not request the exact tenant drain", err)
	}
	claim = uuid.NewString()
	if got, err := journal.Claim(ctx, actor, claim); err != nil || got == nil || got.Claim != claim {
		t.Fatal("closing work was unavailable for a replacement holder", err)
	}
	if err := journal.Complete(ctx, drain, actor, claim, encode(map[string]any{"outcome": "drained"})); err != nil {
		t.Fatal("could not confirm the drain", err)
	}
	if err := writer.FinishRevoke(ctx, closing); err != nil {
		t.Fatal(err)
	}
	if got, err := journal.Read(ctx, drain); err != nil || got != nil {
		t.Fatal("retired lease opened broker work", err)
	}
}

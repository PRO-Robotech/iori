// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

//go:embed schema.sql
var schemaSQL string

func fixtureOrderWriteGuard() orderWriteGuard {
	return orderWriteGuard{validUntil: time.Now().Add(30 * time.Second), check: func(context.Context, pgx.Tx, AcceptedOrder) error { return nil }}
}

func fixtureProofVerification(allowed bool) (ProofVerification, error) {
	if !allowed {
		return ProofVerification{}, nil
	}
	return ProofVerification{ValidUntil: time.Now().Add(30 * time.Second)}, nil
}

func TestDatabaseOrderPostgres(t *testing.T) {
	ctx := t.Context()
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := Scope{InstallationID: "installation", Address: address}
	foreignScope := scope
	foreignScope.Address.EnvironmentID = "ien-00000000000000002"
	poolConfig, foreignPoolConfig, metadataPoolConfig := ownerFixture(t, scope, foreignScope)
	uid := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	var expired atomic.Bool
	cfg := Config{Scope: scope, ClusterID: "database-infra", NamespaceUID: uid(1),
		Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "database/data/account/staging",
		VerifyAdmission: func(_ context.Context, decision Admission, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(string(proof) == string(fixtureProof("renewed", decision)) ||
				!expired.Load() && string(proof) == string(fixtureProof("approval", decision)))
		},
		VerifyResources: func(_ context.Context, observation ResourceAttestation, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(string(proof) == string(fixtureProof("resource", observation)))
		},
		VerifyPublication: func(_ context.Context, observation PublicationAttestation, proof []byte) (ProofVerification, error) {
			return fixtureProofVerification(string(proof) == string(fixtureProof("publication", observation)))
		},
	}
	wal := new(fixtureWAL)
	registry, err := Open(ctx, poolConfig, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(registry.Close)
	metadata, err := OpenMetadataReader(ctx, metadataPoolConfig, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metadata.Close)
	if unsafe, err := OpenMetadataReader(ctx, poolConfig, cfg, wal); unsafe != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writer login opened a metadata reader: %v", err)
	}
	if unsafe, err := Open(ctx, metadataPoolConfig, cfg, wal); unsafe != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("metadata login opened a writer: %v", err)
	}
	key := Key{Scope: scope, RequestID: "primary"}
	first := Admission{Key: key, Class: spec.DatabaseClassPostgresSmall, AttemptID: uid(2), DecisionID: uid(20), ControllerSubjectID: "service_account:controller",
		AssignmentGeneration: 1, SpecRevision: 1, SpecDigest: digest([]byte("spec")), ProtectedTargetsDigest: digest([]byte("targets"))}
	accept := func(input Admission) (AcceptedOrder, error) {
		return registry.Accept(ctx, input, fixtureProof("approval", input))
	}
	pin := func(key Key, attempt string, resources Resources) (Resources, error) {
		observation := ResourceAttestation{key, attempt, resources}
		return registry.pinResources(ctx, observation, fixtureProof("resource", observation), fixtureOrderWriteGuard())
	}
	publish := func(key Key, attempt string, resources Resources, binding Binding) (Publication, error) {
		observation := PublicationAttestation{
			ResourceAttestation: ResourceAttestation{key, attempt, resources}, Binding: binding, Vault: cfg.Vault,
		}
		return registry.publish(ctx, observation, fixtureProof("publication", observation), fixtureOrderWriteGuard())
	}
	checkError := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
	}

	_, err = registry.Accept(ctx, first, []byte("bare GetTarget"))
	checkError(err, ErrDenied)
	_, err = registry.Find(ctx, key)
	checkError(err, ErrNotFound)
	wrongClass := first
	wrongClass.Class = "postgres-large"
	_, err = accept(wrongClass)
	checkError(err, ErrInvalid)
	foreign := first
	foreign.Key.Scope = foreignScope
	_, err = accept(foreign)
	checkError(err, ErrDenied)
	_, err = registry.Find(ctx, foreign.Key)
	checkError(err, ErrDenied)

	type attempt struct {
		order AcceptedOrder
		err   error
	}
	ready := make(chan struct{})
	results := make(chan attempt, 2)
	next := first
	next.AttemptID, next.DecisionID, next.AssignmentGeneration = uid(3), uid(21), 2
	for _, contender := range []Admission{first, next} {
		go func() {
			<-ready
			order, err := accept(contender)
			results <- attempt{order, err}
		}()
	}
	close(ready)
	win, lose := <-results, <-results
	if win.err != nil {
		win, lose = lose, win
	}
	if win.err != nil || !errors.Is(lose.err, ErrConflict) || win.order.Key != key || win.order.AcceptedAt.IsZero() {
		t.Fatalf("expected one immutable admission and one conflict: %+v / %+v", win, lose)
	}
	accepted := win.order
	replayed, err := accept(accepted.Admission)
	if err != nil || replayed != accepted {
		t.Fatalf("admission replay diverged: %+v (%v)", replayed, err)
	}
	claimAlias := accepted.Admission
	claimAlias.Key.RequestID = "other"
	_, err = accept(claimAlias)
	checkError(err, ErrConflict)
	claimAlias = accepted.Admission
	claimAlias.SpecRevision++
	_, err = accept(claimAlias)
	checkError(err, ErrConflict)

	resources := Resources{ClusterID: cfg.ClusterID, NamespaceUID: cfg.NamespaceUID,
		DatabaseClusterUID: uid(4), DatabaseUID: uid(5), RuntimeRoleUID: uid(6)}
	binding, err := registry.ExpectedBinding(key)
	if err != nil || binding.LogicalVersion != "initial" || binding.Reference.Version != "1" {
		t.Fatalf("expected stable version 1 binding: %+v (%v)", binding, err)
	}
	_, err = publish(key, accepted.AttemptID, resources, binding)
	checkError(err, ErrNotFound)
	_, err = pin(key, uid(7), resources)
	checkError(err, ErrDenied)
	observation := ResourceAttestation{key, accepted.AttemptID, resources}
	_, err = registry.pinResources(ctx, observation, fixtureProof("approval", accepted.Admission), fixtureOrderWriteGuard())
	checkError(err, ErrDenied)
	for range 2 {
		pinned, err := pin(key, accepted.AttemptID, resources)
		if err != nil || pinned != resources {
			t.Fatalf("resource pin failed: %+v (%v)", pinned, err)
		}
	}
	wrongResources := resources
	wrongResources.DatabaseUID = uid(8)
	_, err = registry.pinResources(ctx, ResourceAttestation{key, accepted.AttemptID, wrongResources},
		fixtureProof("resource", observation), fixtureOrderWriteGuard())
	checkError(err, ErrDenied)
	_, err = pin(key, accepted.AttemptID, wrongResources)
	checkError(err, ErrConflict)
	_, err = publish(key, accepted.AttemptID, wrongResources, binding)
	checkError(err, ErrConflict)
	_, err = registry.publish(ctx, PublicationAttestation{ResourceAttestation: observation, Binding: binding, Vault: cfg.Vault},
		[]byte("caller claims database is ready"), fixtureOrderWriteGuard())
	checkError(err, ErrDenied)
	wrongBinding := binding
	wrongBinding.Reference.Path = "database/data/account/staging-other/primary"
	_, err = publish(key, accepted.AttemptID, resources, wrongBinding)
	checkError(err, ErrInvalid)
	wrongBinding = binding
	wrongBinding.Reference.Version = "2"
	_, err = publish(key, accepted.AttemptID, resources, wrongBinding)
	checkError(err, ErrInvalid)

	wal.unavailable.Store(true)
	_, err = publish(key, accepted.AttemptID, resources, binding)
	checkError(err, ErrUnavailable)
	_, err = registry.Find(ctx, key)
	checkError(err, ErrUnavailable)
	wal.unavailable.Store(false)
	published, err := publish(key, accepted.AttemptID, resources, binding)
	if err != nil || published.Binding != binding || published.Resources != resources || published.SourceRevision != "1" ||
		!workloaddelivery.ValidMaterialDigest(published.SourceDigest) || published.Keys() != [2]string{"ca", "dsn"} || published.PublishedAt.IsZero() {
		t.Fatalf("expected one durable binding publication: %+v (%v)", published, err)
	}
	order, err := registry.Find(ctx, key)
	if err != nil || order.Accepted != accepted || order.Resources == nil || *order.Resources != resources || order.Publication == nil ||
		*order.Publication != published || !workloaddelivery.ValidMaterialDigest(order.ResourceEvidenceDigest) ||
		!workloaddelivery.ValidMaterialDigest(published.EvidenceDigest) {
		t.Fatalf("order and publication snapshots differ: %+v (%v)", order, err)
	}
	read, err := registry.FindBinding(ctx, scope, binding.SourceID, binding.LogicalVersion)
	if err != nil || read != published {
		t.Fatalf("logical lookup returned a different publication: %+v (%v)", read, err)
	}
	productReader, err := NewMetadataReader(ctx, metadataPoolConfig, cfg, wal)
	checkError(err, nil)
	t.Cleanup(productReader.Close)
	verifyPublishedMetadata(t, productReader, published, wal)
	_, err = registry.FindBinding(ctx, foreign.Key.Scope, binding.SourceID, binding.LogicalVersion)
	checkError(err, ErrDenied)
	_, err = registry.FindBinding(ctx, scope, binding.SourceID, "other-version")
	checkError(err, ErrNotFound)
	wrongBinding = binding
	wrongBinding.LogicalVersion = "other-version"
	_, err = publish(key, accepted.AttemptID, resources, wrongBinding)
	checkError(err, ErrInvalid)

	other := first
	other.Key.RequestID, other.AttemptID, other.DecisionID = "reporting", uid(9), uid(22)
	wal.unavailable.Store(true)
	_, err = accept(other)
	checkError(err, ErrUnavailable)
	wal.unavailable.Store(false)
	expired.Store(true)
	_, err = accept(other)
	checkError(err, ErrDenied)
	prior, err := registry.Find(ctx, other.Key)
	if err != nil || prior.Accepted.Admission != other || prior.Accepted.EvidenceDigest != digest(fixtureProof("approval", other)) {
		t.Fatalf("lost WAL response did not preserve the original admission: %+v (%v)", prior, err)
	}
	fresh, err := registry.Accept(ctx, other, fixtureProof("renewed", other))
	if err != nil || fresh != prior.Accepted {
		t.Fatalf("a newly verified envelope changed the persisted decision: %+v (%v)", fresh, err)
	}
	_, err = pin(other.Key, other.AttemptID, resources)
	checkError(err, ErrConflict)
	additional := Resources{ClusterID: cfg.ClusterID, NamespaceUID: cfg.NamespaceUID,
		DatabaseClusterUID: uid(10), DatabaseUID: uid(11), RuntimeRoleUID: uid(12)}
	if _, err := pin(other.Key, other.AttemptID, additional); err != nil {
		t.Fatal(err)
	}
	_, err = publish(other.Key, other.AttemptID, additional, binding)
	checkError(err, ErrInvalid)

	verifyScopeIsolation(t, registry, foreignPoolConfig, foreign, uid)
	var foreignCount int
	if err := metadata.store.pool.QueryRow(ctx, `SELECT count(*) FROM iori_db_order.publications WHERE environment_id = $1`,
		foreignScope.Address.EnvironmentID).Scan(&foreignCount); err != nil || foreignCount != 0 {
		t.Fatalf("metadata login accessed another environment: count %d, error %v", foreignCount, err)
	}
	_, err = metadata.store.pool.Exec(ctx, `INSERT INTO iori_db_order.publications (installation_id) VALUES ($1)`, scope.InstallationID)
	var metadataDenied *pgconn.PgError
	if !errors.As(err, &metadataDenied) || metadataDenied.Code != "42501" {
		t.Fatalf("metadata login was not denied a physical append: %v", err)
	}

	_, err = registry.pool.Exec(ctx, `UPDATE iori_db_order.orders SET class = 'postgres-small'`)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("owner runtime can mutate an immutable admission: %v", err)
	}
}

func verifyPublishedMetadata(t *testing.T, registry *MetadataReader, publication Publication, wal *fixtureWAL) {
	t.Helper()
	ctx := t.Context()
	var observations int
	declaration := declarationDecision(func(_ context.Context, request referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
		results := make([]service.BindingResult, len(request.Queries))
		for i, query := range request.Queries {
			results[i] = service.BindingResult{Query: query, Available: request.Actor.SubjectID == "user:app-owner"}
		}
		return results, nil
	})
	approve := func(_ context.Context, request referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
		now := time.Now().UTC()
		query := request.Query
		return DatabaseWorkloadApproval{Scope: query.Scope, ClientID: query.ClientID, ServiceAccountID: query.ServiceAccountID,
			Vault: publication.Vault, MeasuredAt: now, ExpiresAt: now.Add(time.Second),
			Slots: []ApprovedDatabaseSlot{{Selector: query.Selectors[0], Reference: publication.Binding.Reference}}}, nil
	}
	observe := func(_ context.Context, pub Publication) (DatabaseBindingObservation, error) {
		if pub != publication {
			t.Fatal("the live liveness check did not use the committed publication")
		}
		observations++
		return liveMetadata(pub), nil
	}
	authority, err := registry.Metadata(declaration, approve, observe)
	if err != nil {
		t.Fatal(err)
	}
	scope := publication.Key.Scope
	logical := publication.Binding
	request := referencemeta.DatabaseDeclarationCheck{InstallationID: scope.InstallationID,
		Peer:  referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole},
		Actor: referencemeta.DatabaseDeclarationActor{SubjectID: "user:app-owner", ExpiresAt: time.Now().Add(time.Minute)},
		Queries: []service.BindingQuery{{Address: scope.Address, Kind: "database", ComponentID: "notes", EnvName: "DATABASE_URL",
			SourceID: logical.SourceID, Version: logical.LogicalVersion, Key: "dsn"}}}
	decisions, err := authority.CheckDatabaseDeclarations(ctx, request)
	if err != nil || len(decisions) != 1 || !decisions[0].Available || observations != 1 {
		t.Fatalf("expected the exact published version at D5: %v (%v), live reads %d", decisions, err, observations)
	}
	workload := referencemeta.DatabaseWorkloadCheck{
		Peer: referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseVerifierRole},
		Query: referencemeta.DatabaseWorkloadQuery{ServiceAccountID: "app", ClientID: "launcher",
			Scope: workloaddelivery.Scope{InstallationID: scope.InstallationID, AccountID: scope.Address.AccountID,
				ProjectID: scope.Address.ProjectID, ApplicationID: scope.Address.ApplicationID, EnvironmentID: scope.Address.EnvironmentID},
			Selectors: []referencemeta.DatabaseWorkloadSelector{{Slot: "DATABASE_URL", SourceID: logical.SourceID, Version: logical.LogicalVersion, Key: "dsn"}}},
	}
	seen, err := authority.ReadApprovedDatabaseBindings(ctx, workload)
	if err != nil || len(seen.Bindings) != 1 || seen.Bindings[0].SourceDigest != publication.SourceDigest ||
		seen.Bindings[0].Reference != logical.Reference || observations != 2 {
		t.Fatalf("expected the exact published version at D6: %v (%v), live reads %d", seen, err, observations)
	}
	wal.unavailable.Store(true)
	defer wal.unavailable.Store(false)
	decisions, err = authority.CheckDatabaseDeclarations(ctx, request)
	if decisions != nil || !errors.Is(err, ErrUnavailable) || observations != 2 {
		t.Fatalf("an unconfirmed PostgreSQL lookup produced a D5 result: %v (%v), live reads %d", decisions, err, observations)
	}
	seen, err = authority.ReadApprovedDatabaseBindings(ctx, workload)
	if seen.Bindings != nil || !errors.Is(err, ErrUnavailable) || observations != 2 {
		t.Fatalf("an unconfirmed PostgreSQL lookup produced D6 metadata: %v (%v), live reads %d", seen, err, observations)
	}
	declarationOnly, err := registry.Metadata(declaration, nil, observe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarationOnly.ReadApprovedDatabaseBindings(ctx, workload); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("declaration-only installation accepted a workload request: %v", err)
	}
}

func fixtureProof(stage string, fact any) []byte { return fmt.Appendf(nil, "%s %v", stage, fact) }

func verifyScopeIsolation(t *testing.T, registry *Store, foreignPool *pgxpool.Config, foreign Admission, uid func(int) string) {
	t.Helper()
	ctx := t.Context()
	foreign.AttemptID, foreign.DecisionID = uid(30), uid(31)
	cfg := registry.config
	cfg.Scope = foreign.Key.Scope
	cfg.VaultPathPrefix = "database/data/account/other-environment"
	if wrong, err := Open(ctx, registry.pool.Config(), cfg, new(fixtureWAL)); wrong != nil || !errors.Is(err, ErrUnavailable) {
		if wrong != nil {
			wrong.Close()
		}
		t.Fatalf("a runtime login opened a foreign scope: %v", err)
	}
	other, err := Open(ctx, foreignPool, cfg, new(fixtureWAL))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	if _, err := other.Accept(ctx, foreign, fixtureProof("renewed", foreign)); err != nil {
		t.Fatal(err)
	}
	resources := Resources{ClusterID: cfg.ClusterID, NamespaceUID: cfg.NamespaceUID,
		DatabaseClusterUID: uid(32), DatabaseUID: uid(33), RuntimeRoleUID: uid(34)}
	resource := ResourceAttestation{foreign.Key, foreign.AttemptID, resources}
	if _, err := other.pinResources(ctx, resource, fixtureProof("resource", resource), fixtureOrderWriteGuard()); err != nil {
		t.Fatal(err)
	}
	binding, err := other.ExpectedBinding(foreign.Key)
	if err != nil {
		t.Fatal(err)
	}
	publication := PublicationAttestation{ResourceAttestation: resource, Binding: binding, Vault: cfg.Vault}
	if _, err := other.publish(ctx, publication, fixtureProof("publication", publication), fixtureOrderWriteGuard()); err != nil {
		t.Fatal(err)
	}

	for _, conn := range []struct {
		store *Store
		other Scope
	}{{registry, cfg.Scope}, {other, registry.config.Scope}} {
		tx, err := conn.store.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE iori_db_order_runtime`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('iori.environment_id', $1, true)`, conn.other.Address.EnvironmentID); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"orders", "resources", "publications"} {
			var total, visible int
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE environment_id = $1) FROM iori_db_order.`+table,
				conn.other.Address.EnvironmentID).Scan(&total, &visible); err != nil || total == 0 || visible != 0 {
				t.Fatalf("%s leaked a foreign row or hid the allowed rows: total=%d foreign=%d (%v)", table, total, visible, err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}

	raw := func(wantCode, query string, args ...any) {
		t.Helper()
		_, err := registry.pool.Exec(ctx, query, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != wantCode {
			t.Fatalf("raw SQL scope guard wanted SQLSTATE %s: %v", wantCode, err)
		}
	}
	proofDigest := digest([]byte("raw SQL"))
	raw("42501", `SELECT * FROM iori_db_order.runtime_scopes`)
	raw("42501", `INSERT INTO iori_db_order.orders (`+keyColumns+`, class, attempt_id, decision_id, controller_subject_id,
		assignment_generation, spec_revision, spec_digest, targets_digest, evidence_digest)
		VALUES ($1,$2,$3,$4,$5,'forged','postgres-small',$6::text::uuid,$7::text::uuid,'service_account:controller',1,1,$8,$8,$8)`,
		append(scopeArgs(cfg.Scope), uid(35), uid(36), proofDigest)...)
	const resourcesInsert = `INSERT INTO iori_db_order.resources (` + scopeColumns + `, attempt_id, cluster_id,
		namespace_uid, database_cluster_uid, database_uid, runtime_role_uid, evidence_digest)
		VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8::text::uuid,$9::text::uuid,$10::text::uuid,$11::text::uuid,$12)`
	resourceArgs := []any{foreign.AttemptID, cfg.ClusterID, cfg.NamespaceUID, uid(37), uid(38), uid(39), proofDigest}
	raw("42501", resourcesInsert, append(scopeArgs(cfg.Scope), resourceArgs...)...)
	raw("23503", resourcesInsert, append(scopeArgs(registry.config.Scope), resourceArgs...)...)
	const publicationInsert = `INSERT INTO iori_db_order.publications (` + scopeColumns + `, attempt_id, source_id,
		logical_version, vault_origin, vault_namespace, vault_kv_mount, vault_path, kv_version, evidence_digest)
		VALUES ($1,$2,$3,$4,$5,$6::text::uuid,'forged','initial','https://vault.example','','database','database/data/forged',1,$7)`
	raw("42501", publicationInsert, append(scopeArgs(cfg.Scope), foreign.AttemptID, proofDigest)...)
	raw("23503", publicationInsert, append(scopeArgs(registry.config.Scope), foreign.AttemptID, proofDigest)...)
}

type fixtureWAL struct{ unavailable atomic.Bool }

func (w *fixtureWAL) ReadWALReadiness(ctx context.Context, boundary store.WALBoundary) (error, error) {
	if w.unavailable.Load() || boundary.InsertLSN == "" || store.RequestClassFromContext(ctx) != store.ReadinessProbeRequest {
		return ErrUnavailable, nil
	}
	return ctx.Err(), nil
}

func (w *fixtureWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, ErrUnavailable
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "database-order-test-standby"}, nil
}

func (w *fixtureWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if w.unavailable.Load() || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return ErrUnavailable
	}
	return nil
}

func ownerFixture(t *testing.T, scope, otherScope Scope) (*pgxpool.Config, *pgxpool.Config, *pgxpool.Config) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	const admin, database, login = "iori_dl01_admin", "iori_database_order_store_test", "iori_database_order_fixture_login"
	const otherLogin = "iori_database_order_fixture_other_login"
	const metadataLogin = "iori_database_order_fixture_metadata_login"
	parse := func(user, db string) *pgxpool.Config {
		config, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s user=%s dbname=%s sslmode=disable", socket, user, db))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	connect := func(user, db string) *pgxpool.Pool {
		pool, err := pgxpool.NewWithConfig(t.Context(), parse(user, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	cluster := connect(admin, "postgres")
	var isolated bool
	if err := cluster.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	execute := func(pool *pgxpool.Pool, query string, args ...any) {
		if _, err := pool.Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	execute(cluster, `DO $$ BEGIN
		PERFORM pg_advisory_xact_lock(20261211020000);
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_db_order_runtime') THEN
			CREATE ROLE iori_db_order_runtime NOLOGIN NOINHERIT;
		END IF;
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_db_order_metadata') THEN
			CREATE ROLE iori_db_order_metadata NOLOGIN NOINHERIT;
		END IF;
	END $$`)
	execute(cluster, `CREATE ROLE iori_database_order_fixture_login LOGIN IN ROLE iori_db_order_runtime`)
	execute(cluster, `CREATE ROLE iori_database_order_fixture_other_login LOGIN IN ROLE iori_db_order_runtime`)
	execute(cluster, `CREATE ROLE iori_database_order_fixture_metadata_login LOGIN IN ROLE iori_db_order_metadata`)
	execute(cluster, `CREATE DATABASE iori_database_order_store_test`)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, statement := range []string{"DROP DATABASE " + database, "DROP ROLE " + login, "DROP ROLE " + otherLogin, "DROP ROLE " + metadataLogin} {
			if _, err := cluster.Exec(ctx, statement); err != nil {
				t.Error(err)
			}
		}
	})
	owner := connect(admin, database)
	execute(owner, `CREATE SCHEMA iori_db_order`)
	execute(owner, schemaSQL, pgx.QueryExecModeSimpleProtocol)
	execute(owner, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_db_order_runtime, iori_db_order_metadata`)
	for _, enrolled := range []struct {
		login string
		scope Scope
	}{{login, scope}, {otherLogin, otherScope}, {metadataLogin, scope}} {
		args := append(scopeArgs(enrolled.scope), enrolled.login)
		execute(owner, `INSERT INTO iori_db_order.runtime_scopes (login_oid, login_name, `+scopeColumns+`)
			SELECT oid, rolname, $1, $2, $3, $4, $5 FROM pg_catalog.pg_roles WHERE rolname = $6`, args...)
	}
	return parse(login, database), parse(otherLogin, database), parse(metadataLogin, database)
}
